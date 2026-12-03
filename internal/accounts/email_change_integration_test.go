package accounts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
)

func emailSetup(t *testing.T) (accountFixture, *accountmail.Store) {
	t.Helper()
	f, store := verificationSetup(t)
	f.service.config = f.config
	return f, store
}

const currentPassword = "  é 🔑 � correct  "

func requestChange(t *testing.T, f accountFixture, c *p.AccountCredential, address string) *p.Workflow {
	t.Helper()
	out, err := f.service.RequestEmailChange(context.Background(), c.Token, p.EmailChangeRequest{ProposedEmail: p.Email(address), CurrentPassword: currentPassword, BrowserContext: f.browser(c.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func activate(f accountFixture, c *p.AccountCredential, id p.ID) (*p.Workflow, error) {
	return f.service.ActivateEmailChange(context.Background(), c.Token, id, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
}

// approvePrevious uses the old address's link to approve the change.
func approvePrevious(t *testing.T, f accountFixture, proof p.Secret) {
	t.Helper()
	pre := f.preauth(t)
	if err := f.service.ConfirmEmailFromLink(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)}); err != nil {
		t.Fatal("previous address approval:", err)
	}
}
func dispatchChange(t *testing.T, store *accountmail.Store, rejectOld bool) (p.Secret, p.Secret) {
	t.Helper()
	var proof, cancel p.Secret
	for range 2 {
		did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
			switch m.Purpose {
			case "new_mailbox":
				proof = p.Secret(strings.Split(m.Link, "#token=")[1])
			case "email_change_notice":
				cancel = p.Secret(strings.Split(m.Link, "#token=")[1])
				if rejectOld {
					return &accountmail.DeliveryError{Permanent: true}
				}
			default:
				t.Fatal("unexpected proof template")
			}
			return nil
		}))
		if err != nil || !did {
			t.Fatalf("mail dispatch: %v %v", did, err)
		}
	}
	if !p.ValidSecret(string(proof)) || !p.ValidSecret(string(cancel)) || proof == cancel {
		t.Fatal("proof families")
	}
	return proof, cancel
}
func terminalCount(t *testing.T, f accountFixture, id p.ID) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE event_type='account_email.change_ended' AND payload->>'workflow_id'=$1`, string(id)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestEmailChangeQueueRollbackAndDisabledRestart(t *testing.T) {
	f, store := emailSetup(t)
	ctx := context.Background()
	c := f.login(t)
	first := requestChange(t, f, c, "next@example.test")
	proof, _ := dispatchChange(t, store, false)
	mailSQL(t, f, `INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,expires_at)
	SELECT $1,$2,'email_change_completed_new','{"recipient":"capacity@example.test","token":""}'::bytea,clock_timestamp()+interval '1 hour' FROM generate_series(1,999)`, f.userID, first.RequestID)
	allowMail(t, f)
	_, err := f.service.RequestEmailChange(ctx, c.Token, p.EmailChangeRequest{ProposedEmail: "other@example.test", CurrentPassword: currentPassword, BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "temporarily_unavailable")
	var state string
	var queued, workflows int
	if err = f.pool.QueryRow(ctx, `SELECT state FROM account_workflows WHERE id=$1`, first.RequestID).Scan(&state); err != nil || state != "pending" || terminalCount(t, f, first.RequestID) != 0 {
		t.Fatal("failed enqueue closed previous request")
	}
	if err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM account_mail_outbox WHERE payload IS NOT NULL),(SELECT count(*) FROM account_workflows WHERE purpose='email_change')`).Scan(&queued, &workflows); err != nil || queued != 999 || workflows != 1 {
		t.Fatal("partial replacement committed")
	}
	mailSQL(t, f, `DELETE FROM account_mail_outbox WHERE purpose='email_change_completed_new'`)
	// Turning selfservice off closes the change, and turning it on again
	// doesn't revive it.
	if err = f.service.disableWorkflows(ctx, "email_change"); err != nil {
		t.Fatal(err)
	}
	if terminalCount(t, f, first.RequestID) != 1 {
		t.Fatal("turning selfservice off did not close replacement")
	}
	f.service, err = New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.service.ConfigureVerification(store)
	_, err = prove(f, c, proof)
	code(t, err, "proof_invalid_or_expired")
}

func TestCurrentVerificationRemainsVisibleBesideEmailChange(t *testing.T) {
	f, _ := emailSetup(t)
	c := f.login(t)
	ctx := context.Background()
	current := issueVerification(t, f, c)
	allowMail(t, f)
	replacement := requestChange(t, f, c, "next@example.test")
	account, err := f.service.OwnAccount(ctx, c.Token)
	if err != nil || account.PendingEmail.RequestID != replacement.RequestID {
		t.Fatal("replacement state hidden", err)
	}
	verification, err := f.service.GetCurrentEmailVerification(ctx, c.Token)
	if err != nil || verification.RequestID != current.RequestID || verification.Purpose != "current_email_verification" || verification.MailStatus != "queued" {
		t.Fatal("current verification hidden by replacement", err)
	}
	pre := f.preauth(t)
	_, err = f.service.GetCurrentEmailVerification(ctx, pre.Token)
	code(t, err, "authentication_required")
	var consumed int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_tokens WHERE purpose IN ('current_verification','new_mailbox') AND consumed_at IS NOT NULL`).Scan(&consumed); err != nil || consumed != 0 {
		t.Fatal("status read consumed mailbox authority")
	}
}

// Review finding S12: a password alone must not move the recovery address.
// The change needs the current password and both mailboxes.
func TestEmailChangeNeedsPasswordAndBothAddresses(t *testing.T) {
	f, store := emailSetup(t)
	ctx := context.Background()
	c := f.login(t)
	for _, password := range []p.Password{"wrong", "é 🔑 � correct"} {
		_, err := f.service.RequestEmailChange(ctx, c.Token, p.EmailChangeRequest{ProposedEmail: "attacker@example.test", CurrentPassword: password, BrowserContext: f.browser(c.CSRFToken)})
		code(t, err, "authentication_failed")
	}
	mailSQL(t, f, `DELETE FROM login_throttles`)
	request := requestChange(t, f, c, "next@example.test")
	proof, previous := dispatchChange(t, store, false)
	ready, err := prove(f, c, proof)
	if err != nil || ready.State != "ready" || len(ready.RequiredProofs) != 1 || ready.RequiredProofs[0] != "current_mailbox" {
		t.Fatalf("new mailbox proof: %+v %v", ready, err)
	}
	_, err = activate(f, c, request.RequestID)
	code(t, err, "state_changed")
	approvePrevious(t, f, previous)
	pre := f.preauth(t)
	err = f.service.ConfirmEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: previous, BrowserContext: f.browser(pre.CSRFToken)})
	code(t, err, "proof_invalid_or_expired")
	account, err := f.service.OwnAccount(ctx, c.Token)
	if err != nil || len(account.PendingEmail.RequiredProofs) != 0 {
		t.Fatal("approval not shown", err)
	}
	if out, err := activate(f, c, request.RequestID); err != nil || !out.AcceptedEmailChanged {
		t.Fatal("approved change not saved", err)
	}
}

// Email and password changes share one budget of current-password checks.
// Anyone can invent a cookie and the CSRF value that goes with it, so a
// request must not count against that budget before its session is known to
// be a signed-in one. A signed-in person's guesses still count.
func TestOnlySignedInRequestsSpendThePasswordCheckBudget(t *testing.T) {
	f, _ := emailSetup(t)
	ctx := context.Background()
	if err := f.service.ConfigurePassword(passwordWriterFixture{}); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`)
	ip := p.ClientIP("203.0.113.30")
	browser := func(token p.Secret) p.BrowserContext {
		b := f.browser(csrf(token, p.AccountFamily))
		b.ClientIP = &ip
		return b
	}
	changeEmail := func(token p.Secret, password p.Password) error {
		_, err := f.service.RequestEmailChange(ctx, token, p.EmailChangeRequest{ProposedEmail: "next@example.test", CurrentPassword: password, BrowserContext: browser(token)})
		return err
	}
	changePassword := func(token p.Secret) error {
		request := f.passwordRequest(t, &p.AccountCredential{})
		request.BrowserContext = browser(token)
		_, err := f.service.ChangePassword(ctx, token, request)
		return err
	}
	invented, err := secret()
	if err != nil {
		t.Fatal(err)
	}
	signedOut := f.login(t)
	if err = f.service.Logout(ctx, signedOut.Token, p.EmptyMutation{BrowserContext: f.browser(signedOut.CSRFToken)}); err != nil {
		t.Fatal(err)
	}
	// More attempts than one address is allowed in a window.
	for _, token := range []p.Secret{invented, signedOut.Token, f.preauth(t).Token} {
		for range 21 {
			code(t, changeEmail(token, currentPassword), "authentication_required")
			code(t, changePassword(token), "authentication_required")
		}
	}
	var counted int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_admission_buckets WHERE scope IN ('fresh_ip','fresh_global')`).Scan(&counted); err != nil || counted != 0 {
		t.Fatal("requests without a signed-in session were counted", counted, err)
	}
	c := f.login(t)
	for range 20 {
		code(t, changeEmail(c.Token, "wrong"), "authentication_failed")
	}
	code(t, changeEmail(c.Token, currentPassword), "rate_limited")
	code(t, changePassword(c.Token), "rate_limited")
}

func TestEmailChangeUnsupportedOldMailboxNeedsAssistance(t *testing.T) {
	f, store := emailSetup(t)
	ctx := context.Background()
	mailSQL(t, f, `UPDATE users SET email='person@exämple.test' WHERE id=$1`, f.userID)
	c := f.login(t)
	request := requestChange(t, f, c, "supported@example.test")
	var proof p.Secret
	did, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
		proof = p.Secret(strings.Split(m.Link, "#token=")[1])
		return nil
	}))
	if err != nil || !did {
		t.Fatal(err)
	}
	if _, err = prove(f, c, proof); err != nil {
		t.Fatal(err)
	}
	_, err = activate(f, c, request.RequestID)
	code(t, err, "state_changed")
	var failures int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE purpose='email_change_notice' AND state='failed' AND payload IS NULL`).Scan(&failures); err != nil || failures != 1 {
		t.Fatal("undeliverable old address not recorded", err)
	}
}

func TestEmailChangeCompletionRevokesBrowserSessions(t *testing.T) {
	f, store := emailSetup(t)
	ctx := context.Background()
	c := f.login(t)
	other := f.login(t)
	mailSQL(t, f, `INSERT INTO web_sessions(user_id,token_hash,idle_expires_at,absolute_expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, f.userID, digest("management"))
	mailSQL(t, f, `INSERT INTO api_tokens(user_id,name,token_hash,token_hint,expires_at) VALUES($1,'preserved',$2,'hint',clock_timestamp()+interval '1 hour')`, f.userID, digest("api"))
	request := requestChange(t, f, c, "next@example.test")
	proof, cancel := dispatchChange(t, store, false)
	account, err := f.service.OwnAccount(ctx, c.Token)
	if err != nil || account.Email.Address != "profile@example.test" || account.Email.Verified || account.PendingEmail.State != "pending" {
		t.Fatal("staging changed accepted address")
	}
	_, err = activate(f, c, request.RequestID)
	code(t, err, "state_changed")
	_, err = prove(f, c, cancel)
	code(t, err, "proof_invalid_or_expired")
	ready, err := prove(f, other, proof)
	if err != nil || ready.State != "ready" || ready.AcceptedEmailChanged {
		t.Fatal("mailbox proof activated address")
	}
	_, err = prove(f, other, proof)
	code(t, err, "proof_invalid_or_expired")
	_, err = activate(f, c, request.RequestID)
	code(t, err, "state_changed")
	approvePrevious(t, f, cancel)
	out, err := activate(f, c, request.RequestID)
	if err != nil || out.State != "completed" || !out.AcceptedEmailChanged {
		t.Fatal("activation failed", err)
	}
	if terminalCount(t, f, request.RequestID) != 1 {
		t.Fatal("terminal outcome not unique")
	}
	for _, session := range []*p.AccountCredential{c, other} {
		_, err = f.service.OwnAccount(ctx, session.Token)
		code(t, err, "authentication_required")
	}
	var liveBrowser, liveAPI int
	if err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM web_sessions WHERE revoked_at IS NULL),(SELECT count(*) FROM api_tokens WHERE revoked_at IS NULL)`).Scan(&liveBrowser, &liveAPI); err != nil || liveBrowser != 0 || liveAPI != 1 {
		t.Fatal("browser/API revocation incorrect", err)
	}
	// Durable completion notices have no credential and survive the closed workflow.
	recipients := map[string]bool{}
	for range 2 {
		did, e := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
			if !strings.HasPrefix(m.Purpose, "email_change_completed_") || m.Link != "" {
				t.Fatal("completion notice has bearer")
			}
			recipients[m.Recipient] = true
			return nil
		}))
		if e != nil || !did {
			t.Fatal("completion notice lost", e)
		}
	}
	if !recipients["profile@example.test"] || !recipients["next@example.test"] {
		t.Fatal("completion notice recipients")
	}
	// A fresh process reads the accepted address without any directory dependency.
	restarted, err := New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	restarted.ConfigureVerification(store)
	f.service = restarted
	after := f.login(t)
	account, err = f.service.OwnAccount(ctx, after.Token)
	if err != nil || account.Email.Address != "next@example.test" || !account.Email.Verified || account.Email.Version != 2 || account.DirectoryProjection.State != "pending" {
		t.Fatal("accepted address did not survive restart", err)
	}
	var leaked bool
	if err = f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE payload::text LIKE '%'||$1||'%' OR payload::text LIKE '%'||$2||'%')`, string(proof), string(cancel)).Scan(&leaked); err != nil || leaked {
		t.Fatal("proof in audit")
	}
}

func TestEmailChangeResendReplacementCancelAndExpiry(t *testing.T) {
	f, store := emailSetup(t)
	ctx := context.Background()
	c := f.login(t)
	first := requestChange(t, f, c, "next@example.test")
	oldProof, cancel := dispatchChange(t, store, false)
	_, err := f.service.ResendEmailChange(ctx, c.Token, first.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "rate_limited")
	allowMail(t, f)
	next, err := f.service.ResendEmailChange(ctx, c.Token, first.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	if err != nil || next.ExpiresAt != first.ExpiresAt || next.RequestID != first.RequestID {
		t.Fatal("resend changed deadline", err)
	}
	_, err = prove(f, c, oldProof)
	code(t, err, "proof_invalid_or_expired")
	var newProof p.Secret
	store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
		newProof = p.Secret(strings.Split(m.Link, "#token=")[1])
		return nil
	}))
	if newProof == oldProof || !p.ValidSecret(string(newProof)) {
		t.Fatal("resend did not rotate proof")
	}
	// The original old-mailbox cancellation remains exact and usable after resend.
	pre := f.preauth(t)
	err = f.service.CancelEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: cancel, BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil || terminalCount(t, f, first.RequestID) != 1 {
		t.Fatal("link cancellation failed", err)
	}
	_, err = prove(f, c, newProof)
	code(t, err, "proof_invalid_or_expired")
	_, err = f.service.OwnAccount(ctx, pre.Token)
	code(t, err, "authentication_required")
	allowMail(t, f)
	second := requestChange(t, f, c, "other@example.test")
	err = f.service.CancelEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: cancel, BrowserContext: f.browser(pre.CSRFToken)})
	if err == nil {
		t.Fatal("old cancellation cancelled successor")
	}
	var live bool
	if err = f.pool.QueryRow(ctx, `SELECT ended_at IS NULL FROM account_workflows WHERE id=$1`, second.RequestID).Scan(&live); err != nil || !live {
		t.Fatal("successor changed")
	}
	allowMail(t, f)
	third := requestChange(t, f, c, "third@example.test")
	if third.RequestID == second.RequestID || terminalCount(t, f, second.RequestID) != 1 {
		t.Fatal("replacement not terminal")
	}
	// Expiry never renews by resend; cleanup creates exactly one terminal audit.
	mailSQL(t, f, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, third.RequestID)
	_, err = f.service.ResendEmailChange(ctx, c.Token, third.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "state_changed")
	if err = store.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	if terminalCount(t, f, third.RequestID) != 1 {
		t.Fatal("expiry audit missing")
	}
	var ciphertext int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE payload IS NOT NULL`).Scan(&ciphertext); err != nil || ciphertext != 0 {
		t.Fatal("terminal mail retained")
	}
}

func TestEmailChangeAdministrativeInvalidationAndRightsPreservation(t *testing.T) {
	for _, mutation := range []string{"email_back", "disable_restore", "retire_restore", "password", "rights_profile", "oidc_unlink"} {
		t.Run(mutation, func(t *testing.T) {
			f, store := emailSetup(t)
			c := f.login(t)
			request := requestChange(t, f, c, "next@example.test")
			proof, previous := dispatchChange(t, store, false)
			switch mutation {
			case "email_back":
				mailSQL(t, f, `UPDATE users SET email='other@example.test' WHERE id=$1;`, f.userID)
				mailSQL(t, f, `UPDATE users SET email='profile@example.test' WHERE id=$1`, f.userID)
			case "disable_restore", "retire_restore":
				status := "disabled"
				if mutation == "retire_restore" {
					status = "retired"
				}
				mailSQL(t, f, `UPDATE users SET status=$2 WHERE id=$1`, f.userID, status)
				mailSQL(t, f, `UPDATE users SET status='active' WHERE id=$1`, f.userID)
				c = f.login(t)
			case "password":
				mailSQL(t, f, `SELECT grant_invalidate_account($1,'password')`, f.userID)
				c = f.login(t)
			case "rights_profile":
				mailSQL(t, f, `INSERT INTO domain_owners(domain_id,user_id) VALUES('00000000-0000-7000-8000-000000000000',$1)`, f.userID)
				mailSQL(t, f, `UPDATE users SET display_name='Promoted' WHERE id=$1`, f.userID)
			case "oidc_unlink":
				mailSQL(t, f, `SELECT grant_invalidate_account($1,'oidc')`, f.userID)
			}
			_, err := prove(f, c, proof)
			preserved := mutation == "rights_profile" || mutation == "oidc_unlink"
			if preserved {
				if err != nil {
					t.Fatal("unrelated change invalidated mailbox proof", err)
				}
				approvePrevious(t, f, previous)
				if _, err = activate(f, c, request.RequestID); err != nil {
					t.Fatal(err)
				}
			} else {
				code(t, err, "proof_invalid_or_expired")
			}
			if terminalCount(t, f, request.RequestID) != 1 {
				t.Fatal("terminal race audit not unique")
			}
		})
	}
}

func TestEmailChangeCompetingActivationCancellationAndMailboxProof(t *testing.T) {
	for _, race := range []string{"proof_resend", "proof_cancel", "activate_cancel", "activate_activate", "activate_admin", "activate_disable", "proof_disable", "activate_expiry"} {
		t.Run(race, func(t *testing.T) {
			f, store := emailSetup(t)
			ctx := context.Background()
			c := f.login(t)
			request := requestChange(t, f, c, "next@example.test")
			proof, previous := dispatchChange(t, store, false)
			if strings.HasPrefix(race, "activate") {
				if _, err := prove(f, c, proof); err != nil {
					t.Fatal(err)
				}
				approvePrevious(t, f, previous)
			}
			allowMail(t, f)
			start := make(chan struct{})
			results := make(chan error, 2)
			var wg sync.WaitGroup
			run := func(fn func() error) { wg.Add(1); go func() { defer wg.Done(); <-start; results <- fn() }() }
			if strings.HasPrefix(race, "proof") {
				run(func() error { _, err := prove(f, c, proof); return err })
			} else {
				run(func() error { _, err := activate(f, c, request.RequestID); return err })
			}
			switch race {
			case "proof_resend":
				run(func() error {
					_, err := f.service.ResendEmailChange(ctx, c.Token, request.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
					return err
				})
			case "activate_activate":
				run(func() error { _, err := activate(f, c, request.RequestID); return err })
			case "activate_admin", "activate_disable", "proof_disable", "activate_expiry":
				run(func() error {
					return f.service.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
						if err := accountstate.LockUsers(ctx, tx, f.userID); err != nil {
							return err
						}
						if race == "activate_disable" || race == "proof_disable" {
							_, err := tx.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID)
							return err
						}
						if race == "activate_expiry" {
							if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, f.userID); err != nil {
								return err
							}
							if _, err := accountstate.Read(ctx, tx, f.userID, true); err != nil {
								return err
							}
							_, err := tx.Exec(ctx, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 second',state='expired',ended_at=clock_timestamp() WHERE id=$1 AND ended_at IS NULL`, request.RequestID)
							return err
						}
						_, err := tx.Exec(ctx, `UPDATE users SET email='admin@example.test',revision=revision+1 WHERE id=$1`, f.userID)
						return err
					})
				})
			default:
				run(func() error {
					_, err := f.service.CancelEmailChange(ctx, c.Token, request.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
					return err
				})
			}
			close(start)
			wg.Wait()
			close(results)
			success := 0
			for err := range results {
				if err == nil {
					success++
				} else {
					var safe *Error
					if !errors.As(err, &safe) {
						t.Fatal(err)
					}
				}
			}
			if race == "activate_activate" && success != 1 || success < 1 {
				t.Fatal("race lacks valid winner", success)
			}
			var status string
			if err := f.pool.QueryRow(ctx, `SELECT state FROM account_workflows WHERE id=$1`, request.RequestID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if race == "proof_resend" {
				if status != "ready" && status != "pending" {
					t.Fatal("resend/proof state")
				}
				if _, err := f.service.CancelEmailChange(ctx, c.Token, request.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)}); err != nil {
					t.Fatal(err)
				}
			}
			if terminalCount(t, f, request.RequestID) != 1 {
				t.Fatal("race has multiple/no terminal outcomes")
			}
		})
	}
}
