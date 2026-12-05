package accounts

import (
	"context"
	"errors"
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

type enrollmentDirectoryFunc func(context.Context, string, personpassword.Policy) error

func (f enrollmentDirectoryFunc) CheckEnrollmentTarget(ctx context.Context, u string, p personpassword.Policy) error {
	return f(ctx, u, p)
}

// adminContext stands in for management, which authorizes the administrator
// before asking for a set-password link.
func adminContext() context.Context {
	return change.WithSource(context.Background(), "system")
}

func enrollmentSetup(t *testing.T) (accountFixture, *accountmail.Store) {
	t.Helper()
	f, store := verificationSetup(t)
	f.service.config = f.config
	if err := f.service.ConfigureEnrollment(enrollmentDirectoryFunc(func(_ context.Context, u string, _ personpassword.Policy) error {
		if u != "profile_person" {
			return errors.New("missing exact target")
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`)
	if err := f.service.ConfigurePassword(passwordWriterFixture{write: func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error) {
		return accountstate.Succeeded, nil
	}}); err != nil {
		t.Fatal(err)
	}
	return f, store
}
func invite(t *testing.T, f accountFixture) *Invitation {
	t.Helper()
	out, err := f.service.passwordSetup(adminContext(), f.userID, "administrator")
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func dispatchInvitation(t *testing.T, store *accountmail.Store) p.Secret {
	t.Helper()
	var proof p.Secret
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		if m.Recipient != "profile@example.test" || m.Purpose != "enrollment" || !strings.HasPrefix(m.Link, "https://accounts.example.test/enroll#token=") {
			t.Fatal("wrong invitation recipient/purpose/origin")
		}
		proof = p.Secret(strings.TrimPrefix(m.Link, "https://accounts.example.test/enroll#token="))
		return nil
	}))
	if err != nil || !did || !p.ValidSecret(string(proof)) {
		t.Fatalf("fixture dispatch: %v %v", did, err)
	}
	return proof
}

// A set-password link opens the welcome page until the person has chosen a
// password through Grant; after that it opens the reset page.
func TestASetPasswordLinkOpensTheResetPageOnceAPasswordIsChosen(t *testing.T) {
	f, store := enrollmentSetup(t)
	invite(t, f)
	c := redeemInvitation(t, f, dispatchInvitation(t, store))
	if out, err := f.service.CompleteEnrollment(context.Background(), c.Token, completion(t, f, c)); err != nil || out.State != string(accountstate.Succeeded) {
		t.Fatalf("completion: %v", err)
	}
	// One email per person per interval: the first link went out a while ago.
	mailSQL(t, f, `UPDATE account_mail_outbox SET created_at=created_at-interval '1 day'`)
	invite(t, f)
	var link string
	for range 5 {
		did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
			if m.Purpose == "enrollment" {
				link = m.Link
			}
			return nil
		}))
		if err != nil || !did || link != "" {
			break
		}
	}
	if !strings.HasPrefix(link, "https://accounts.example.test/reset-password#token=") {
		t.Fatal("a set-password link for someone with a chosen password doesn't open the reset page")
	}
}

func redeemInvitation(t *testing.T, f accountFixture, proof p.Secret) *p.EnrollmentCredential {
	t.Helper()
	pre := f.preauth(t)
	out, err := f.service.RedeemEnrollmentProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Family != "enrollment" || out.Token == pre.Token || out.CSRFToken == pre.CSRFToken {
		t.Fatal("wrong credential authority")
	}
	_, err = f.service.Context(context.Background(), pre.Token, []p.Family{p.PreauthenticationFamily})
	code(t, err, "authentication_required")
	return out
}
func completion(t *testing.T, f accountFixture, c *p.EnrollmentCredential) p.PasswordCompletion {
	t.Helper()
	policy, err := personpassword.Read(context.Background(), f.pool)
	if err != nil {
		t.Fatal(err)
	}
	return p.PasswordCompletion{NewPassword: "  Ç 🔐 Enrollment chosen password 7!  ", Confirmation: "  Ç 🔐 Enrollment chosen password 7!  ", ExpectedPolicyRevision: p.Revision(policy.Revision), BrowserContext: f.browser(c.CSRFToken)}
}

func TestInvitationEligibilityAuditAndTrust(t *testing.T) {
	for _, kind := range []string{"ordinary", "privileged", "disabled", "retired", "missing", "invalid_address", "directory_missing", "drift", "pending_policy", "in_progress", "audit"} {
		t.Run(kind, func(t *testing.T) {
			f, _ := enrollmentSetup(t)
			ctx := adminContext()
			uid := f.userID
			allowed := kind == "ordinary" || kind == "privileged"
			switch kind {
			case "privileged":
				mailSQL(t, f, `INSERT INTO domain_owners(domain_id,user_id) VALUES('00000000-0000-7000-8000-000000000000',$1)`, f.userID)
			case "disabled", "retired":
				mailSQL(t, f, `UPDATE users SET status=$2 WHERE id=$1`, f.userID, kind)
			case "missing":
				uid = "00000000-0000-7000-8000-00000000abcd"
			case "invalid_address":
				mailSQL(t, f, `UPDATE users SET email='ü@example.test' WHERE id=$1`, f.userID)
			case "directory_missing", "drift":
				f.service.enrollmentDirectory = enrollmentDirectoryFunc(func(context.Context, string, personpassword.Policy) error { return errors.New("unavailable") })
			case "pending_policy":
				mailSQL(t, f, `UPDATE person_password_policy SET projection_status='pending'`)
			case "in_progress":
				mailSQL(t, f, `INSERT INTO person_password_operations(user_id,source,policy_revision,credential_version,recovery_version,deadline_at)
                VALUES($1,'cli',1,1,1,clock_timestamp()+interval '15 seconds')`, f.userID)
			case "audit":
				f.service.recorder = &change.CaptureRecorder{Err: errors.New("audit unavailable")}
			}
			err := f.service.SendPasswordSetup(ctx, uid)
			if (err == nil) != allowed {
				t.Fatalf("set-password eligibility: %v", err)
			}
			var verified bool
			var workflows, mail, events int
			err = f.pool.QueryRow(context.Background(), `SELECT verified_email_version IS NOT NULL,(SELECT count(*) FROM account_workflows),
                (SELECT count(*) FROM account_mail_outbox),(SELECT count(*) FROM audit_events WHERE event_type='account_enrollment.invited' AND source='system' AND payload->>'reason'='administrator')
                FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&verified, &workflows, &mail, &events)
			if err != nil || verified || workflows != boolInt(allowed) || mail != boolInt(allowed) || events != boolInt(allowed) {
				t.Fatal("issuance trusted mailbox or committed unaudited/invalid mail")
			}
		})
	}
}

func TestEnrollmentAuditFailureAndDisconnectedClaim(t *testing.T) {
	for _, kind := range []string{"proof_audit", "claim_audit", "result_audit", "disconnect"} {
		t.Run(kind, func(t *testing.T) {
			f, store := enrollmentSetup(t)
			invite(t, f)
			proof := dispatchInvitation(t, store)
			var failed atomic.Bool
			f.service.recorder = passwordAuditFailure{&failed}
			if kind == "proof_audit" {
				failed.Store(true)
				pre := f.preauth(t)
				_, err := f.service.RedeemEnrollmentProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
				code(t, err, "temporarily_unavailable")
				failed.Store(false)
				var trusted bool
				if err = f.pool.QueryRow(context.Background(), `SELECT verified_email_version IS NOT NULL FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&trusted); err != nil || trusted {
					t.Fatal("failed audit committed proof")
				}
				redeemInvitation(t, f, proof)
				return
			}
			c := redeemInvitation(t, f, proof)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls atomic.Int32
			f.service.password = passwordWriterFixture{write: func(writeCtx context.Context, _, _, _ string, _ personpassword.Policy) (accountstate.WriteOutcome, error) {
				calls.Add(1)
				if kind == "disconnect" {
					cancel()
					if writeCtx.Err() != nil {
						t.Fatal("browser canceled claimed write")
					}
				}
				if kind == "result_audit" {
					failed.Store(true)
				}
				return accountstate.Succeeded, nil
			}}
			if kind == "claim_audit" {
				failed.Store(true)
			}
			out, err := f.service.CompleteEnrollment(ctx, c.Token, completion(t, f, c))
			if kind == "claim_audit" {
				code(t, err, "temporarily_unavailable")
				if calls.Load() != 0 {
					t.Fatal("unaudited write dispatched")
				}
				if _, err = f.service.Context(context.Background(), c.Token, []p.Family{p.EnrollmentFamily}); err != nil {
					t.Fatal("failed claim consumed authority")
				}
				return
			}
			if err != nil || calls.Load() != 1 {
				t.Fatal("claim lost/retried", err)
			}
			result := *out
			want := "succeeded"
			if kind == "result_audit" {
				want = "uncertain"
			}
			if result.State != want {
				t.Fatal("false password certainty")
			}
			_, err = f.service.Context(context.Background(), c.Token, []p.Family{p.EnrollmentFamily})
			code(t, err, "authentication_required")
		})
	}
}

func TestEnrollmentOneUseLimitedAuthorityAndSignInIndependence(t *testing.T) {
	f, store := enrollmentSetup(t)
	ctx := context.Background()
	invite(t, f)
	proof := dispatchInvitation(t, store)
	// A scanner can read context/policy without touching the proof.
	pre := f.preauth(t)
	if _, err := f.service.PasswordPolicy(ctx, pre.Token); err != nil {
		t.Fatal(err)
	}
	c := redeemInvitation(t, f, proof)
	var verified bool
	var sessions, links int
	var parent, expires time.Time
	err := f.pool.QueryRow(ctx, `SELECT security.verified_email_version=security.email_version,(SELECT count(*) FROM account_sessions WHERE family='account'),
        (SELECT count(*) FROM account_oidc_links),w.expires_at,session.absolute_expires_at FROM account_security_state security
        JOIN account_workflows w ON w.user_id=security.user_id JOIN account_sessions session ON session.workflow_id=w.id WHERE session.token_hash=$1`, digest(string(c.Token))).Scan(&verified, &sessions, &links, &parent, &expires)
	if err != nil || !verified || sessions != 0 || links != 0 || expires.After(parent) || expires.After(time.Now().Add(10*time.Minute)) {
		t.Fatalf("mailbox/session boundary: %v", err)
	}
	for _, families := range [][]p.Family{{p.AccountFamily}, {p.PreauthenticationFamily}, {p.ResetFamily}} {
		_, err = f.service.Context(ctx, c.Token, families)
		code(t, err, "authentication_required")
	}
	if _, err = f.service.OwnAccount(ctx, c.Token); err == nil {
		t.Fatal("enrollment became normal account")
	}
	pre = f.preauth(t)
	_, err = f.service.RedeemEnrollmentProof(ctx, pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
	code(t, err, "proof_invalid_or_expired")
	// Rights and normal sign-in configuration do not change this authority.
	mailSQL(t, f, `INSERT INTO domain_owners(domain_id,user_id) VALUES('00000000-0000-7000-8000-000000000000',$1)`, f.userID)
	mailSQL(t, f, `UPDATE users SET display_name='Promoted person' WHERE id=$1`, f.userID)
	mailSQL(t, f, `UPDATE account_sign_in_state SET method='oidc',revision=revision+1`)
	if _, err = f.service.Context(ctx, c.Token, []p.Family{p.EnrollmentFamily}); err != nil {
		t.Fatal("identity-bound capability depended on sign-in or rights")
	}
	if _, err = f.service.PasswordPolicy(ctx, c.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.CompleteEnrollment(ctx, c.Token, completion(t, f, c)); err != nil {
		t.Fatal(err)
	}
	_, err = f.service.Context(ctx, c.Token, []p.Family{p.EnrollmentFamily})
	code(t, err, "authentication_required")
}

func TestEnrollmentReplacementInvalidationAndRestart(t *testing.T) {
	for _, stage := range []string{"proof", "limited"} {
		for _, kind := range []string{"reissue", "email_back", "lifecycle_restore", "password", "expiry", "selfservice_off", "restart"} {
			t.Run(stage+"_"+kind, func(t *testing.T) {
				f, store := enrollmentSetup(t)
				ctx := context.Background()
				invite(t, f)
				proof := dispatchInvitation(t, store)
				var c *p.EnrollmentCredential
				if stage == "limited" {
					c = redeemInvitation(t, f, proof)
				}
				wantValid := kind == "restart"
				switch kind {
				case "reissue":
					allowMail(t, f)
					invite(t, f)
				case "email_back":
					mailSQL(t, f, `UPDATE users SET email='changed@example.test' WHERE id=$1`, f.userID)
					mailSQL(t, f, `UPDATE users SET email='profile@example.test' WHERE id=$1`, f.userID)
				case "lifecycle_restore":
					mailSQL(t, f, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID)
					mailSQL(t, f, `UPDATE users SET status='active' WHERE id=$1`, f.userID)
				case "password":
					mailSQL(t, f, `SELECT grant_invalidate_account($1,'password')`, f.userID)
				case "expiry":
					mailSQL(t, f, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '25 hours',expires_at=clock_timestamp()-interval '1 minute'`)
				case "selfservice_off":
					if err := f.service.disableWorkflows(ctx, "enrollment"); err != nil {
						t.Fatal(err)
					}
				case "restart":
					s, err := New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
					if err != nil {
						t.Fatal(err)
					}
					s.mail = f.service.mail
					s.password = f.service.password
					s.enrollmentDirectory = f.service.enrollmentDirectory
					f.service = s
				}
				var err error
				if c != nil {
					_, err = f.service.CompleteEnrollment(ctx, c.Token, completion(t, f, c))
				} else {
					pre := f.preauth(t)
					_, err = f.service.RedeemEnrollmentProof(ctx, pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
				}
				if (err == nil) != wantValid {
					t.Fatalf("stale capability: %v", err)
				}
			})
		}
	}
}

func TestEnrollmentClaimsOnceWithoutOldPasswordAndPreservesTokens(t *testing.T) {
	for _, outcome := range []accountstate.WriteOutcome{accountstate.Succeeded, accountstate.Rejected, accountstate.NotSent, accountstate.Uncertain} {
		t.Run(string(outcome), func(t *testing.T) {
			f, store := enrollmentSetup(t)
			invite(t, f)
			proof := dispatchInvitation(t, store)
			browser := f.login(t)
			c := redeemInvitation(t, f, proof)
			mailSQL(t, f, `INSERT INTO api_tokens(user_id,name,token_hash,token_hint,expires_at) VALUES($1,'retained',$2,'fixture',clock_timestamp()+interval '1 hour')`, f.userID, digest("retained"))
			var calls atomic.Int32
			f.service.password = passwordWriterFixture{verify: func(context.Context, string, string, personpassword.Policy) error {
				t.Fatal("enrollment checked old password")
				return nil
			}, write: func(ctx context.Context, u, old, next string, _ personpassword.Policy) (accountstate.WriteOutcome, error) {
				calls.Add(1)
				if old != "" || u != "profile_person" || next != "  Ç 🔐 Enrollment chosen password 7!  " {
					t.Fatal("wrong bytes/authority")
				}
				db, err := pgx.Connect(ctx, f.pool.Config().ConnString())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close(ctx)
				var safe bool
				err = db.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM account_sessions WHERE user_id=$1 AND revoked_at IS NULL)
                    AND EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND source='enrollment' AND dispatched_at IS NOT NULL)`, f.userID).Scan(&safe)
				if err != nil || !safe {
					t.Fatal("LDAP preceded durable claim/revocation")
				}
				return outcome, nil
			}}
			out, err := f.service.CompleteEnrollment(context.Background(), c.Token, completion(t, f, c))
			var refused *Error
			errors.As(err, &refused)
			if outcome == accountstate.Rejected {
				code(t, err, "password_policy_rejected")
			} else if outcome == accountstate.NotSent {
				code(t, err, "temporarily_unavailable")
			} else if err != nil || out.State != string(outcome) || out.Source != "enrollment" {
				t.Fatalf("completion: %+v %v", out, err)
			}
			if calls.Load() != 1 {
				t.Fatal("write count")
			}
			_, err = f.service.Context(context.Background(), browser.Token, []p.Family{p.AccountFamily})
			code(t, err, "authentication_required")
			_, err = f.service.CompleteEnrollment(context.Background(), c.Token, completion(t, f, c))
			code(t, err, "authentication_required")
			// A password the directory refused leaves the welcome link going
			// on, in a new session.
			if resumed := refused != nil && refused.Resumed != nil; resumed != (outcome == accountstate.Rejected) {
				t.Fatalf("link resumed: %v", resumed)
			}
			if outcome == accountstate.Rejected {
				again := &p.EnrollmentCredential{Family: refused.Resumed.Family, Token: refused.Resumed.Token, CSRFToken: refused.Resumed.CSRFToken, ExpiresAt: refused.Resumed.ExpiresAt}
				outcome = accountstate.Succeeded
				if out, err = f.service.CompleteEnrollment(context.Background(), again.Token, completion(t, f, again)); err != nil || out.State != "succeeded" || again.Family != "enrollment" {
					t.Fatal("another password after a refused one:", err)
				}
			}
			var verified, retained bool
			err = f.pool.QueryRow(context.Background(), `SELECT verified_email_version=email_version,(SELECT revoked_at IS NULL FROM api_tokens WHERE name='retained') FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&verified, &retained)
			if err != nil || !verified || !retained {
				t.Fatal("password outcome erased actual mailbox proof/API token")
			}
		})
	}
}

func TestEnrollmentPreclaimValidationAndConcurrentRedemption(t *testing.T) {
	f, store := enrollmentSetup(t)
	invite(t, f)
	proof := dispatchInvitation(t, store)
	pre1, pre2 := f.preauth(t), f.preauth(t)
	var wg sync.WaitGroup
	results := make(chan *p.EnrollmentCredential, 2)
	failures := make(chan error, 2)
	for _, pre := range []*p.PreauthIssued{pre1, pre2} {
		wg.Add(1)
		go func(pre *p.PreauthIssued) {
			defer wg.Done()
			c, err := f.service.RedeemEnrollmentProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
			results <- c
			failures <- err
		}(pre)
	}
	wg.Wait()
	close(results)
	close(failures)
	var c *p.EnrollmentCredential
	failed := 0
	for value := range results {
		if value != nil {
			if c != nil {
				t.Fatal("two capabilities issued")
			}
			c = value
		}
	}
	for err := range failures {
		if err != nil {
			failed++
		}
	}
	if c == nil || failed != 1 {
		t.Fatal("redemption race")
	}
	good := completion(t, f, c)
	for _, kind := range []string{"confirmation", "common", "too_long", "missing_category", "revision", "csrf", "origin", "wrong_family", "missing_directory", "policy_drift"} {
		request := good
		token := c.Token
		want := "password_policy_rejected"
		switch kind {
		case "confirmation":
			request.Confirmation = "different"
		case "common":
			request.NewPassword, request.Confirmation = "passwordpassword", "passwordpassword"
		case "too_long":
			request.NewPassword = p.Password("Aa7!" + strings.Repeat("a", 61))
			request.Confirmation = request.NewPassword
			want = "password_too_long"
		case "missing_category":
			// The character-mix rule is off unless the administrator turns it on.
			// That is a new revision; the cases after this one show it too.
			mailSQL(t, f, `UPDATE person_password_policy SET require_mix=true`)
			mailSQL(t, f, `UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`)
			good = completion(t, f, c)
			request = good
			request.NewPassword, request.Confirmation = "lowercase7!", "lowercase7!"
		case "revision":
			request.ExpectedPolicyRevision = 999
			want = "state_changed"
		case "csrf":
			request.BrowserContext.CSRFToken = p.Secret(strings.Repeat("A", 43))
			want = "csrf_invalid"
		case "origin":
			request.BrowserContext.Origin = "https://evil.example.test"
			want = "origin_invalid"
		case "wrong_family":
			token = f.preauth(t).Token
			want = "authentication_required"
		case "missing_directory", "policy_drift":
			f.service.enrollmentDirectory = enrollmentDirectoryFunc(func(context.Context, string, personpassword.Policy) error { return personpassword.ErrDrift })
			want = "temporarily_unavailable"
		}
		_, err := f.service.CompleteEnrollment(context.Background(), token, request)
		code(t, err, want)
		if _, err = f.service.Context(context.Background(), c.Token, []p.Family{p.EnrollmentFamily}); err != nil {
			t.Fatal("validation consumed capability")
		}
	}
}

func TestInvitationAndEnrollmentRecheckConcurrentAdministrativeEdit(t *testing.T) {
	for _, phase := range []string{"invite", "complete"} {
		t.Run(phase, func(t *testing.T) {
			f, store := enrollmentSetup(t)
			var c *p.EnrollmentCredential
			if phase == "complete" {
				invite(t, f)
				c = redeemInvitation(t, f, dispatchInvitation(t, store))
			}
			db, err := pgx.Connect(context.Background(), f.pool.Config().ConnString())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close(context.Background())
			f.service.enrollmentDirectory = enrollmentDirectoryFunc(func(ctx context.Context, _ string, _ personpassword.Policy) error {
				_, err := db.Exec(ctx, `UPDATE users SET email='changed@example.test' WHERE id=$1`, f.userID)
				return err
			})
			if phase == "invite" {
				err = f.service.SendPasswordSetup(adminContext(), f.userID)
			} else {
				_, err = f.service.CompleteEnrollment(context.Background(), c.Token, completion(t, f, c))
			}
			if err == nil {
				t.Fatal("concurrent edit bypassed recheck")
			}
			var writes int
			if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM person_password_operations`).Scan(&writes); err != nil || writes != 0 {
				t.Fatal("edit race claimed LDAP write")
			}
		})
	}
}
