package accounts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/personpassword"
)

func recoverySetup(t *testing.T) (accountFixture, *accountmail.Store) {
	t.Helper()
	f, store := enrollmentSetup(t)
	f.service.config = f.config
	if err := f.service.ConfigureRecovery(f.service.enrollmentDirectory); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	return f, store
}
func requestReset(t *testing.T, f accountFixture, pre *p.PreauthIssued, username string, ip int) {
	t.Helper()
	address := p.ClientIP(fmt.Sprintf("198.51.100.%d", ip))
	browser := f.browser(pre.CSRFToken)
	browser.ClientIP = &address
	out, err := f.service.RequestRecovery(context.Background(), pre.Token, p.RecoveryRequest{Username: p.Username(username), BrowserContext: browser})
	if err != nil || out.Message != recoveryAccepted {
		t.Fatal("non-generic intake", err)
	}
}
func processReset(t *testing.T, f accountFixture) {
	t.Helper()
	did, err := f.service.ProcessRecoveryStep(context.Background())
	if err != nil || !did {
		t.Fatal("intake worker", did, err)
	}
}
func recoveryProof(t *testing.T, store *accountmail.Store) p.Secret {
	t.Helper()
	var proof p.Secret
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		if m.Recipient != "profile@example.test" || m.Purpose != "recovery" || !strings.HasPrefix(m.Link, "https://accounts.example.test/reset-password#token=") {
			t.Fatal("wrong recovery recipient/purpose/origin")
		}
		proof = p.Secret(strings.TrimPrefix(m.Link, "https://accounts.example.test/reset-password#token="))
		return nil
	}))
	if err != nil || !did || !p.ValidSecret(string(proof)) {
		t.Fatal("capture-only recovery dispatch", err)
	}
	return proof
}
func startReset(t *testing.T, f accountFixture, store *accountmail.Store) p.Secret {
	t.Helper()
	requestReset(t, f, f.preauth(t), "profile_person", 1)
	processReset(t, f)
	return recoveryProof(t, store)
}
func redeemReset(t *testing.T, f accountFixture, proof p.Secret) *p.ResetCredential {
	t.Helper()
	pre := f.preauth(t)
	out, err := f.service.RedeemRecoveryProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil || out.Family != "reset" {
		t.Fatal("reset redemption", err)
	}
	return out
}
func resetCompletion(t *testing.T, f accountFixture, c *p.ResetCredential) p.PasswordCompletion {
	t.Helper()
	policy, err := personpassword.Read(context.Background(), f.pool)
	if err != nil {
		t.Fatal(err)
	}
	return p.PasswordCompletion{NewPassword: "  Ç 🔐 Recovery chosen password 7!  ", Confirmation: "  Ç 🔐 Recovery chosen password 7!  ", ExpectedPolicyRevision: p.Revision(policy.Revision), BrowserContext: f.browser(c.CSRFToken)}
}

func TestRecoveryIntakeIsGenericBeforeResolution(t *testing.T) {
	for _, kind := range []string{"eligible", "unknown", "disabled", "retired", "unverified", "invalid_mailbox", "directory_missing", "drift", "in_progress", "administrator"} {
		t.Run(kind, func(t *testing.T) {
			f, _ := recoverySetup(t)
			username := "profile_person"
			var directoryCalls atomic.Int32
			f.service.enrollmentDirectory = enrollmentDirectoryFunc(func(context.Context, string, personpassword.Policy) error {
				directoryCalls.Add(1)
				if kind == "directory_missing" {
					return errors.New("missing")
				}
				return nil
			})
			switch kind {
			case "unknown":
				username = "unknown_person"
			case "administrator":
				username = "administrator"
			case "disabled", "retired":
				mailSQL(t, f, `UPDATE users SET status=$2 WHERE id=$1`, f.userID, kind)
			case "unverified":
				mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=NULL WHERE user_id=$1`, f.userID)
			case "invalid_mailbox":
				mailSQL(t, f, `UPDATE users SET email='ü@example.test' WHERE id=$1`, f.userID)
			case "drift":
				mailSQL(t, f, `UPDATE person_password_policy SET projection_status='failed'`)
			case "in_progress":
				mailSQL(t, f, `INSERT INTO person_password_operations(user_id,source,policy_revision,credential_version,recovery_version,deadline_at) VALUES($1,'cli',1,1,1,clock_timestamp()+interval '15 seconds')`, f.userID)
			}
			pre := f.preauth(t)
			requestReset(t, f, pre, username, 1)
			var queued string
			var count int
			if err := f.pool.QueryRow(context.Background(), `SELECT username,(SELECT count(*) FROM account_workflows) FROM account_recovery_intake`).Scan(&queued, &count); err != nil || queued != username || count != 0 || directoryCalls.Load() != 0 {
				t.Fatal("intake resolved identity before the worker", err)
			}
			processReset(t, f)
			want := 0
			if kind == "eligible" {
				want = 1
			}
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_workflows WHERE purpose='recovery'`).Scan(&count); err != nil || count != want {
				t.Fatalf("eligibility %d wanted %d: %v", count, want, err)
			}
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_recovery_intake WHERE username IS NOT NULL`).Scan(&count); err != nil || count != 0 {
				t.Fatal("terminal identifier retained")
			}
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_throttles`).Scan(&count); err != nil || count != 0 {
				t.Fatal("anonymous recovery affected login lockout")
			}
		})
	}
}

func TestRecoveryIntakeNeverWaitsForIdentityLookup(t *testing.T) {
	f, _ := recoverySetup(t)
	pre := f.preauth(t)
	db, err := pgx.Connect(context.Background(), f.pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(context.Background())
	tx, err := db.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(context.Background(), `LOCK TABLE users IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	// A synchronous lookup would time out on this lock for known and unknown names.
	requestReset(t, f, pre, "profile_person", 1)
	requestReset(t, f, pre, "unknown_person", 1)
}

func TestRecoveryIntakeCapacityAndGlobalSuppression(t *testing.T) {
	f, _ := recoverySetup(t)
	ctx := context.Background()
	pre := f.preauth(t)
	rows := make([][]any, RecoveryQueueLimit)
	for i := range rows {
		rows[i] = []any{"unknown_person"}
	}
	if _, err := f.pool.CopyFrom(ctx, pgx.Identifier{"account_recovery_intake"}, []string{"username"}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"profile_person", "unknown_person"} {
		browser := f.browser(pre.CSRFToken)
		ip := p.ClientIP("198.51.100.10")
		browser.ClientIP = &ip
		_, err := f.service.RequestRecovery(ctx, pre.Token, p.RecoveryRequest{Username: p.Username(name), BrowserContext: browser})
		code(t, err, "temporarily_unavailable")
	}
	mailSQL(t, f, `UPDATE account_recovery_intake SET created_at=clock_timestamp()-interval '10 minutes',expires_at=clock_timestamp()-interval '1 minute'`)
	requestReset(t, f, pre, "profile_person", 1)
	var queued int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM account_recovery_intake WHERE username IS NOT NULL`).Scan(&queued); err != nil || queued != 1 {
		t.Fatal("expired intake did not release capacity", queued, err)
	}
	// With the total used up, every address still gets its own three
	// requests queued. Its later ones get the same answer and are dropped.
	mailSQL(t, f, `INSERT INTO account_admission_buckets(scope,key_hash,window_started_at,attempts) VALUES('recovery_global',$1,clock_timestamp(),1000)
 ON CONFLICT(scope,key_hash) DO UPDATE SET attempts=1000,window_started_at=clock_timestamp()`, digest("global"))
	// Distinct usernames: one already waiting isn't queued twice.
	for i, name := range []string{"profile_person", "unknown_person"} {
		for j := range 5 {
			requestReset(t, f, pre, fmt.Sprintf("%s%d", name, j), 20+i)
		}
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM account_recovery_intake WHERE username IS NOT NULL`).Scan(&queued); err != nil || queued != 7 {
		t.Fatal("global suppression must leave each address exactly its three requests", queued, err)
	}
}

// Forgot password sends no second link while one still works, however often
// and from wherever it is asked, and a new one as soon as none does. So
// nobody can fill a mailbox by asking, or keep its owner from a link.
func TestForgotPasswordSendsOneLinkAtATime(t *testing.T) {
	for _, ends := range []string{"expired", "account changed", "used"} {
		t.Run(ends, func(t *testing.T) {
			f, store := recoverySetup(t)
			ctx := context.Background()
			pre := f.preauth(t)
			ask := func(ip int) {
				t.Helper()
				requestReset(t, f, pre, "profile_person", ip)
				processReset(t, f)
			}
			sent := func() int {
				return mailCount(t, f, `SELECT count(*) FROM account_mail_outbox WHERE purpose='recovery'`)
			}
			ask(1)
			first := recoveryProof(t, store)
			for ip := 2; ip < 12; ip++ {
				ask(ip)
			}
			if n := sent(); n != 1 {
				t.Fatalf("%d links for 11 requests while the first still worked", n)
			}
			// Opening the link starts the reset; asking again neither
			// disturbs it nor sends another.
			reset := redeemReset(t, f, first)
			ask(12)
			if _, err := f.service.Context(ctx, reset.Token, []p.Family{p.ResetFamily}); err != nil {
				t.Fatal("another request disrupted the reset under way", err)
			}
			if n := sent(); n != 1 {
				t.Fatalf("%d links with a reset under way", n)
			}
			switch ends {
			case "expired":
				mailSQL(t, f, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 minute'`)
			case "account changed":
				mailSQL(t, f, `SELECT grant_invalidate_account($1,'password')`, f.userID)
			case "used":
				if _, err := f.service.CompleteRecovery(ctx, reset.Token, resetCompletion(t, f, reset)); err != nil {
					t.Fatal(err)
				}
				// The reset's own "your password was reset" email.
				if did, err := store.Step(ctx, sendFunc(func(context.Context, accountmail.Message) error { return nil })); err != nil || !did {
					t.Fatal("completion notice", did, err)
				}
			}
			ask(13)
			if n := sent(); n != 2 {
				t.Fatalf("%d links once the first no longer worked, want a new one", n)
			}
			redeemReset(t, f, recoveryProof(t, store))
		})
	}
}

// An address over its own limit is told so, whatever username it typed, and
// nothing of its request is kept. Other addresses notice nothing.
func TestForgotPasswordRefusesAnAddressOverItsLimit(t *testing.T) {
	f, _ := recoverySetup(t)
	pre := f.preauth(t)
	ask := func(name string, ip int) error {
		address := p.ClientIP(fmt.Sprintf("198.51.100.%d", ip))
		browser := f.browser(pre.CSRFToken)
		browser.ClientIP = &address
		_, err := f.service.RequestRecovery(context.Background(), pre.Token, p.RecoveryRequest{Username: p.Username(name), BrowserContext: browser})
		return err
	}
	for i := range 5 {
		if err := ask(fmt.Sprintf("someone%d", i), 1); err != nil {
			t.Fatal("request within the address's limit refused", i, err)
		}
	}
	for _, name := range []string{"profile_person", "unknown_person"} {
		code(t, ask(name, 1), "rate_limited")
	}
	if n := mailCount(t, f, `SELECT count(*) FROM account_recovery_intake WHERE username IS NOT NULL`); n != 5 {
		t.Fatalf("%d requests waiting, want the 5 within the limit", n)
	}
	if err := ask("profile_person", 2); err != nil {
		t.Fatal("another address was refused", err)
	}
}

func TestRecoveryPurposeBoundAndIndependentOfSignInOrRights(t *testing.T) {
	f, store := recoverySetup(t)
	proof := startReset(t, f, store)
	reset := redeemReset(t, f, proof)
	for _, family := range []p.Family{p.AccountFamily, p.EnrollmentFamily, p.PreauthenticationFamily} {
		_, err := f.service.Context(context.Background(), reset.Token, []p.Family{family})
		code(t, err, "authentication_required")
	}
	_, err := f.service.OwnAccount(context.Background(), reset.Token)
	code(t, err, "authentication_required")
	mailSQL(t, f, `INSERT INTO domain_owners(domain_id,user_id) VALUES('00000000-0000-7000-8000-000000000000',$1)`, f.userID)
	mailSQL(t, f, `UPDATE account_sign_in_state SET method='oidc',revision=revision+1`)
	mailSQL(t, f, `UPDATE users SET display_name='Privileged person' WHERE id=$1`, f.userID)
	if _, err = f.service.Context(context.Background(), reset.Token, []p.Family{p.ResetFamily}); err != nil {
		t.Fatal("rights/sign-in change invalidated recovery", err)
	}
	if _, err = f.service.PasswordPolicy(context.Background(), reset.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.CompleteRecovery(context.Background(), reset.Token, resetCompletion(t, f, reset)); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryCanRestartAfterLimitedPermissionExpires(t *testing.T) {
	f, store := recoverySetup(t)
	reset := redeemReset(t, f, startReset(t, f, store))
	mailSQL(t, f, `UPDATE account_sessions SET created_at=clock_timestamp()-interval '11 minutes',
 idle_expires_at=clock_timestamp()-interval '1 minute',absolute_expires_at=clock_timestamp()-interval '1 minute'
 WHERE token_hash=$1`, digest(string(reset.Token)))
	requestReset(t, f, f.preauth(t), "profile_person", 2)
	processReset(t, f)
	newReset := redeemReset(t, f, recoveryProof(t, store))
	if _, err := f.service.Context(context.Background(), newReset.Token, []p.Family{p.ResetFamily}); err != nil {
		t.Fatal("expired continuation blocked new reset", err)
	}
}

func TestRecoveryInvalidationAndRestart(t *testing.T) {
	for _, stage := range []string{"proof", "reset"} {
		for _, kind := range []string{"email_back", "lifecycle_restore", "password", "expiry", "selfservice_off", "restart"} {
			t.Run(stage+"_"+kind, func(t *testing.T) {
				f, store := recoverySetup(t)
				proof := startReset(t, f, store)
				var reset *p.ResetCredential
				if stage == "reset" {
					reset = redeemReset(t, f, proof)
				}
				switch kind {
				case "email_back":
					mailSQL(t, f, `UPDATE users SET email='changed@example.test' WHERE id=$1`, f.userID)
					mailSQL(t, f, `UPDATE users SET email='profile@example.test' WHERE id=$1`, f.userID)
				case "lifecycle_restore":
					mailSQL(t, f, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID)
					mailSQL(t, f, `UPDATE users SET status='active' WHERE id=$1`, f.userID)
				case "password":
					mailSQL(t, f, `SELECT grant_invalidate_account($1,'password')`, f.userID)
				case "expiry":
					mailSQL(t, f, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 minute'`)
				case "selfservice_off":
					if err := f.service.disableRecovery(context.Background()); err != nil {
						t.Fatal(err)
					}
				case "restart":
					s, err := New(context.Background(), f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
					if err != nil {
						t.Fatal(err)
					}
					s.mail = f.service.mail
					s.password = f.service.password
					s.recovery = f.service.recovery
					s.enrollmentDirectory = f.service.enrollmentDirectory
					f.service = s
				}
				var err error
				if reset != nil {
					_, err = f.service.CompleteRecovery(context.Background(), reset.Token, resetCompletion(t, f, reset))
				} else {
					pre := f.preauth(t)
					_, err = f.service.RedeemRecoveryProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
				}
				if (err == nil) != (kind == "restart") {
					t.Fatal("stale recovery authority", err)
				}
			})
		}
	}
}

func TestRecoveryClaimsOnceWithoutCurrentPassword(t *testing.T) {
	for _, outcome := range []accountstate.WriteOutcome{accountstate.Succeeded, accountstate.Rejected, accountstate.NotSent, accountstate.Uncertain} {
		t.Run(string(outcome), func(t *testing.T) {
			f, store := recoverySetup(t)
			browser := f.login(t)
			reset := redeemReset(t, f, startReset(t, f, store))
			mailSQL(t, f, `INSERT INTO api_tokens(user_id,name,token_hash,token_hint,expires_at) VALUES($1,'retained',$2,'fixture',clock_timestamp()+interval '1 hour')`, f.userID, digest("retained"))
			var calls atomic.Int32
			f.service.password = passwordWriterFixture{verify: func(context.Context, string, string, personpassword.Policy) error {
				t.Fatal("recovery checked previous password")
				return nil
			}, write: func(ctx context.Context, u, old, next string, _ personpassword.Policy) (accountstate.WriteOutcome, error) {
				calls.Add(1)
				if u != "profile_person" || old != "" || next != "  Ç 🔐 Recovery chosen password 7!  " {
					t.Fatal("wrong recovery target or password bytes")
				}
				db, err := pgx.Connect(ctx, f.pool.Config().ConnString())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close(ctx)
				var safe bool
				err = db.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM account_sessions WHERE user_id=$1 AND revoked_at IS NULL) AND EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND source='recovery' AND dispatched_at IS NOT NULL)`, f.userID).Scan(&safe)
				if err != nil || !safe {
					t.Fatal("write preceded durable claim/revocation", err)
				}
				return outcome, nil
			}}
			out, err := f.service.CompleteRecovery(context.Background(), reset.Token, resetCompletion(t, f, reset))
			var refused *Error
			errors.As(err, &refused)
			if outcome == accountstate.Rejected {
				code(t, err, "password_policy_rejected")
			} else if outcome == accountstate.NotSent {
				code(t, err, "temporarily_unavailable")
			} else if err != nil || out.State != string(outcome) || out.Source != "recovery" {
				t.Fatal("false password result", err)
			}
			if calls.Load() != 1 {
				t.Fatal("write retry")
			}
			_, err = f.service.Context(context.Background(), browser.Token, []p.Family{p.AccountFamily})
			code(t, err, "authentication_required")
			_, err = f.service.CompleteRecovery(context.Background(), reset.Token, resetCompletion(t, f, reset))
			code(t, err, "authentication_required")
			// A password the directory refused leaves the link going on, in a
			// new session: the person chooses another.
			if resumed := refused != nil && refused.Resumed != nil; resumed != (outcome == accountstate.Rejected) {
				t.Fatalf("link resumed: %v", resumed)
			}
			if outcome == accountstate.Rejected {
				if _, err = f.service.Context(context.Background(), refused.Resumed.Token, []p.Family{p.ResetFamily}); err != nil || refused.Resumed.Family != "reset" {
					t.Fatal("resumed reset unusable:", err)
				}
				outcome = accountstate.Succeeded
				if out, err = f.service.CompleteRecovery(context.Background(), refused.Resumed.Token, resetCompletion(t, f, refused.Resumed)); err != nil || out.State != "succeeded" {
					t.Fatal("another password after a refused one:", err)
				}
				if _, err = f.service.Context(context.Background(), refused.Resumed.Token, []p.Family{p.ResetFamily}); err == nil {
					t.Fatal("the link outlived the password it set")
				}
			}
			var retained bool
			var notices int
			if err = f.pool.QueryRow(context.Background(), `SELECT (SELECT revoked_at IS NULL FROM api_tokens WHERE name='retained'),(SELECT count(*) FROM account_mail_outbox WHERE purpose='recovery_completed')`).Scan(&retained, &notices); err != nil || !retained || notices != boolInt(outcome == accountstate.Succeeded) {
				t.Fatal("token preservation/notice", err)
			}
			if outcome == accountstate.Succeeded {
				_, err = store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
					if m.Recipient != "profile@example.test" || m.Purpose != "recovery_completed" || m.Link != "" {
						t.Fatal("wrong completion notice")
					}
					return nil
				}))
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestRecoveryAuditFailuresAndDisconnectedClaim(t *testing.T) {
	for _, kind := range []string{"issuance", "proof", "claim", "result", "disconnect"} {
		t.Run(kind, func(t *testing.T) {
			f, store := recoverySetup(t)
			pre := f.preauth(t)
			requestReset(t, f, pre, "profile_person", 1)
			var failed atomic.Bool
			f.service.recorder = passwordAuditFailure{&failed}
			if kind == "issuance" {
				failed.Store(true)
				_, err := f.service.ProcessRecoveryStep(context.Background())
				code(t, err, "temporarily_unavailable")
				var count int
				if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_tokens WHERE purpose='recovery'`).Scan(&count); err != nil || count != 0 {
					t.Fatal("unaudited proof committed")
				}
				return
			}
			processReset(t, f)
			proof := recoveryProof(t, store)
			if kind == "proof" {
				failed.Store(true)
				pre = f.preauth(t)
				_, err := f.service.RedeemRecoveryProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
				code(t, err, "temporarily_unavailable")
				failed.Store(false)
				redeemReset(t, f, proof)
				return
			}
			reset := redeemReset(t, f, proof)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls atomic.Int32
			f.service.password = passwordWriterFixture{write: func(writeCtx context.Context, _, _, _ string, _ personpassword.Policy) (accountstate.WriteOutcome, error) {
				calls.Add(1)
				if kind == "result" {
					failed.Store(true)
				}
				if kind == "disconnect" {
					cancel()
					if writeCtx.Err() != nil {
						t.Fatal("browser canceled claimed write")
					}
				}
				return accountstate.Succeeded, nil
			}}
			if kind == "claim" {
				failed.Store(true)
			}
			out, err := f.service.CompleteRecovery(ctx, reset.Token, resetCompletion(t, f, reset))
			if kind == "claim" {
				code(t, err, "temporarily_unavailable")
				if calls.Load() != 0 {
					t.Fatal("unaudited write")
				}
				if _, err = f.service.Context(context.Background(), reset.Token, []p.Family{p.ResetFamily}); err != nil {
					t.Fatal("failed claim consumed reset")
				}
				return
			}
			want := "succeeded"
			if kind == "result" {
				want = "uncertain"
			}
			if err != nil || out.State != want || calls.Load() != 1 {
				t.Fatal("false completion certainty", err)
			}
		})
	}
}

func TestRecoveryConcurrentProofsAndValidation(t *testing.T) {
	f, store := recoverySetup(t)
	pre := f.preauth(t)
	// Forgot password sends no second link while one works, so each link is
	// put out of use while the next is made. Two links that both work must
	// still give one reset.
	var proofs []p.Secret
	for i := 0; i < 2; i++ {
		requestReset(t, f, pre, "profile_person", 1)
		processReset(t, f)
		proofs = append(proofs, recoveryProof(t, store))
		mailSQL(t, f, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE purpose='recovery'`)
	}
	mailSQL(t, f, `UPDATE account_tokens SET revoked_at=NULL WHERE purpose='recovery'`)
	pre1, pre2 := f.preauth(t), f.preauth(t)
	var wg sync.WaitGroup
	results := make(chan *p.ResetCredential, 2)
	for i, pre := range []*p.PreauthIssued{pre1, pre2} {
		wg.Add(1)
		go func(pre *p.PreauthIssued, proof p.Secret) {
			defer wg.Done()
			out, _ := f.service.RedeemRecoveryProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
			results <- out
		}(pre, proofs[i])
	}
	wg.Wait()
	close(results)
	var reset *p.ResetCredential
	for out := range results {
		if out != nil {
			if reset != nil {
				t.Fatal("two proven resets")
			}
			reset = out
		}
	}
	if reset == nil {
		t.Fatal("no proven reset")
	}
	for _, kind := range []string{"mismatch", "revision", "csrf", "origin", "drift", "wrong_family"} {
		req := resetCompletion(t, f, reset)
		token := reset.Token
		want := "password_policy_rejected"
		switch kind {
		case "mismatch":
			req.Confirmation = "different"
		case "revision":
			req.ExpectedPolicyRevision++
			want = "state_changed"
		case "csrf":
			req.BrowserContext.CSRFToken = p.Secret(strings.Repeat("A", 43))
			want = "csrf_invalid"
		case "origin":
			req.BrowserContext.Origin = "https://evil.example.test"
			want = "origin_invalid"
		case "drift":
			f.service.enrollmentDirectory = enrollmentDirectoryFunc(func(context.Context, string, personpassword.Policy) error { return personpassword.ErrDrift })
			want = "temporarily_unavailable"
		case "wrong_family":
			token = f.preauth(t).Token
			want = "authentication_required"
		}
		_, err := f.service.CompleteRecovery(context.Background(), token, req)
		code(t, err, want)
		if _, err = f.service.Context(context.Background(), reset.Token, []p.Family{p.ResetFamily}); err != nil {
			t.Fatal("validation consumed authority")
		}
	}
	var operations int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM person_password_operations`).Scan(&operations); err != nil || operations != 0 {
		t.Fatal("invalid form claimed password")
	}
}

func TestRecoveryIntakeLeaseRestartExpiryAndKeyLoss(t *testing.T) {
	for _, kind := range []string{"restart", "expiry", "stale_lease"} {
		t.Run(kind, func(t *testing.T) {
			f, _ := recoverySetup(t)
			requestReset(t, f, f.preauth(t), "profile_person", 1)
			switch kind {
			case "restart":
				worker := *f.service
				f.service = &worker
			case "expiry":
				mailSQL(t, f, `UPDATE account_recovery_intake SET created_at=clock_timestamp()-interval '10 minutes',expires_at=clock_timestamp()-interval '1 minute'`)
			case "stale_lease":
				mailSQL(t, f, `UPDATE account_recovery_intake SET state='leased',lease_id=uuidv7(),lease_until=clock_timestamp()-interval '1 minute'`)
			}
			_, err := f.service.ProcessRecoveryStep(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var count int
			want := 1
			if kind == "expiry" {
				want = 0
			}
			if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_tokens WHERE purpose='recovery'`).Scan(&count); err != nil || count != want {
				t.Fatal("lease/key eligibility", err)
			}
		})
	}
}

func TestRecoveryPublicResponseShape(t *testing.T) {
	f, _ := recoverySetup(t)
	pre := f.preauth(t)
	var first []byte
	for i, name := range []string{"profile_person", "unknown_person", "administrator", "profile_person"} {
		ip := p.ClientIP("198.51.100.9")
		req := p.RecoveryRequest{Username: p.Username(name), BrowserContext: f.browser(pre.CSRFToken)}
		req.BrowserContext.ClientIP = &ip
		start := time.Now()
		out, err := f.service.RequestRecovery(context.Background(), pre.Token, req)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(out)
		if i == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			t.Fatal("enumerable response")
		}
		t.Logf("intake sample %d: %s (%d bytes)", i, elapsed, len(raw))
	}
}

func TestLinkStatusExplainsUsedAndExpiredLinksWithoutUsingThem(t *testing.T) {
	f, store := recoverySetup(t)
	status := func(proof p.Secret) string {
		t.Helper()
		pre := f.preauth(t)
		out, err := f.service.LinkStatus(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
		if err != nil {
			t.Fatal(err)
		}
		return out.Purpose + " " + out.State
	}
	if got := status(p.Secret(strings.Repeat("A", 43))); got != " invalid" {
		t.Fatal("unknown link:", got)
	}
	proof := startReset(t, f, store)
	for range 2 {
		if got := status(proof); got != "recovery valid" {
			t.Fatal("checking used up the link:", got)
		}
	}
	var expires time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT expires_at FROM account_tokens WHERE token_hash=$1`, digest(string(proof))).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE account_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest(string(proof)))
	if got := status(proof); got != "recovery expired" {
		t.Fatal("expired link:", got)
	}
	mailSQL(t, f, `UPDATE account_tokens SET expires_at=$2 WHERE token_hash=$1`, digest(string(proof)), expires)
	redeemReset(t, f, proof)
	if got := status(proof); got != "recovery used" {
		t.Fatal("used link:", got)
	}
}
