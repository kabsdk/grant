package accounts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
)

type sendFunc func(context.Context, accountmail.Message) error

func (f sendFunc) Send(ctx context.Context, m accountmail.Message) error { return f(ctx, m) }

func TestPlainHTTPEmailProofLifecycle(t *testing.T) {
	f := accountSetup(t, nil)
	f.config.Origin = "http://127.0.0.1:8081"
	f.config.PlainHTTP = true
	f.service.config = f.config
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	c := f.login(t)
	issueVerification(t, f, c)
	var message accountmail.Message
	// Capture in memory: no SMTP connection or real recipient is involved.
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		message = m
		return nil
	}))
	prefix := f.config.Origin + "/email/confirm#token="
	if err != nil || !did || message.Recipient != "profile@example.test" || !strings.HasPrefix(message.Link, prefix) {
		t.Fatal("HTTP verification link did not use the configured origin", err)
	}
	proof := p.Secret(strings.TrimPrefix(message.Link, prefix))
	if _, err = prove(f, c, proof); err != nil {
		t.Fatal("HTTP confirmation failed", err)
	}
	account, err := f.service.OwnAccount(context.Background(), c.Token)
	if err != nil || !account.Email.Verified {
		t.Fatal("HTTP verification did not update the account", err)
	}
	_, err = prove(f, c, proof)
	code(t, err, "proof_invalid_or_expired")
}

func verificationSetup(t *testing.T) (accountFixture, *accountmail.Store) {
	t.Helper()
	f := accountSetup(t, nil)
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	f.service.config = f.config
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	return f, store
}
func issueVerification(t *testing.T, f accountFixture, session *p.AccountCredential) *p.Workflow {
	t.Helper()
	out, err := f.service.RequestCurrentEmailVerification(context.Background(), session.Token, p.EmptyMutation{BrowserContext: f.browser(session.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func dispatchVerification(t *testing.T, store *accountmail.Store) p.Secret {
	t.Helper()
	var proof p.Secret
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		if m.Recipient != "profile@example.test" || !strings.HasPrefix(m.Link, "https://accounts.example.test/email/confirm#token=") {
			t.Fatal("wrong fixed recipient/origin/template")
		}
		proof = p.Secret(strings.TrimPrefix(m.Link, "https://accounts.example.test/email/confirm#token="))
		return nil
	}))
	if err != nil || !did || !p.ValidSecret(string(proof)) {
		t.Fatalf("dispatch failed: %v %v", did, err)
	}
	return proof
}
func prove(f accountFixture, c *p.AccountCredential, proof p.Secret) (*p.Workflow, error) {
	return f.service.RecordMailboxProof(context.Background(), c.Token, p.EmailProof{Token: proof, BrowserContext: f.browser(c.CSRFToken)})
}
func mailSQL(t *testing.T, f accountFixture, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}
func allowMail(t *testing.T, f accountFixture) {
	t.Helper()
	mailSQL(t, f, `UPDATE account_mail_outbox SET created_at=clock_timestamp()-interval '61 seconds'`)
}

func TestCurrentVerificationIdentityPurposeVersionsAndOneUse(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	out := issueVerification(t, f, c)
	if out.State != "pending" || out.MailStatus != "queued" || out.AcceptedEmailChanged {
		t.Fatal("incorrect queued state")
	}
	proof := dispatchVerification(t, store)
	var payload []byte
	var status string
	if err := f.pool.QueryRow(ctx, `SELECT payload,state FROM account_mail_outbox`).Scan(&payload, &status); err != nil || payload != nil || status != "accepted" {
		t.Fatal("accepted mail retained secret")
	}
	account, err := f.service.OwnAccount(ctx, c.Token)
	if err != nil || account.Email.Verified || account.PendingEmail.MailStatus != "accepted" || !slices.Contains(account.Actions, "verify_email") {
		t.Fatal("SMTP acceptance became verification")
	}
	mailSQL(t, f, `INSERT INTO users(username,display_name,email,uid_number,home_directory) VALUES('another_person','Another','another@example.test',30002,'/home/another')`)
	pre := f.preauth(t)
	other, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "another_person", Password: "  é 🔑 � correct  ", BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = prove(f, other, proof)
	code(t, err, "proof_invalid_or_expired")
	_, err = f.service.Context(ctx, proof, []p.Family{p.AccountFamily, p.ResetFamily})
	code(t, err, "authentication_required")
	_, err = f.service.RecordMailboxProof(ctx, c.Token, p.EmailProof{Token: proof, BrowserContext: p.BrowserContext{Origin: f.config.Origin, CSRFToken: other.CSRFToken}})
	code(t, err, "csrf_invalid")
	mailSQL(t, f, `UPDATE account_tokens SET purpose='recovery' WHERE token_hash=$1`, digest(string(proof)))
	_, err = prove(f, c, proof)
	code(t, err, "proof_invalid_or_expired")
	mailSQL(t, f, `UPDATE account_tokens SET purpose='current_verification' WHERE token_hash=$1`, digest(string(proof)))
	// Rights/profile/provider changes preserve this identity-bound mailbox proof.
	mailSQL(t, f, `INSERT INTO domain_owners(domain_id,user_id) VALUES('00000000-0000-7000-8000-000000000000',$1)`, f.userID)
	mailSQL(t, f, `UPDATE users SET display_name='New profile' WHERE id=$1`, f.userID)
	mailSQL(t, f, `SELECT grant_invalidate_account($1,'oidc')`, f.userID)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := prove(f, c, proof); results <- e }()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for e := range results {
		if e == nil {
			succeeded++
		} else {
			code(t, e, "proof_invalid_or_expired")
		}
	}
	if succeeded != 1 {
		t.Fatal("competing proofs did not have exactly one success")
	}
	account, err = f.service.OwnAccount(ctx, c.Token)
	if err != nil || !account.Email.Verified || account.PendingEmail.State != "completed" || slices.Contains(account.Actions, "verify_email") {
		t.Fatal("verification result missing")
	}
	var audits int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='account_email.verified' AND actor_user_id=$1 AND credential_type='account_session' AND NOT payload::text LIKE '%'||$2||'%'`, f.userID, string(proof)).Scan(&audits); err != nil || audits != 1 {
		t.Fatal("verification audit missing or secret logged")
	}
}

func TestVerificationReissueCancellationAndDurableResendBounds(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	first := issueVerification(t, f, c)
	proof := dispatchVerification(t, store)
	_, err := f.service.RequestCurrentEmailVerification(ctx, c.Token, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "rate_limited")
	allowMail(t, f)
	next := issueVerification(t, f, c)
	if first.RequestID != next.RequestID || first.ExpiresAt != next.ExpiresAt {
		t.Fatal("resend extended original deadline")
	}
	_, err = prove(f, c, proof)
	code(t, err, "proof_invalid_or_expired")
	newProof := dispatchVerification(t, store)
	if proof == newProof {
		t.Fatal("resend retained token")
	}
	_, err = f.service.CancelCurrentEmailVerification(ctx, c.Token, next.RequestID, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = prove(f, c, newProof)
	code(t, err, "proof_invalid_or_expired")
	var live int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE payload IS NOT NULL`).Scan(&live); err != nil || live != 0 {
		t.Fatal("cancellation retained mail payload")
	}
	for range 3 {
		allowMail(t, f)
		issueVerification(t, f, c)
	}
	allowMail(t, f)
	_, err = f.service.RequestCurrentEmailVerification(ctx, c.Token, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "rate_limited")
	// Counters are shared state, not reset by creating another service.
	s, err := New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	s.ConfigureVerification(store)
	_, err = s.RequestCurrentEmailVerification(ctx, c.Token, p.EmptyMutation{BrowserContext: f.browser(c.CSRFToken)})
	code(t, err, "rate_limited")
}

func TestVerificationInvalidationExpiryAndDisabledRestart(t *testing.T) {
	for _, mutation := range []string{"email", "lifecycle", "password", "expiry", "selfservice_off"} {
		t.Run(mutation, func(t *testing.T) {
			f, store := verificationSetup(t)
			ctx := context.Background()
			c := f.login(t)
			issueVerification(t, f, c)
			proof := dispatchVerification(t, store)
			switch mutation {
			case "email":
				mailSQL(t, f, `UPDATE users SET email='changed@example.test' WHERE id=$1`, f.userID)
				mailSQL(t, f, `UPDATE users SET email='profile@example.test' WHERE id=$1`, f.userID)
			case "lifecycle":
				mailSQL(t, f, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID)
				mailSQL(t, f, `UPDATE users SET status='active' WHERE id=$1`, f.userID)
				c = f.login(t)
			case "password":
				mailSQL(t, f, `SELECT grant_invalidate_account($1,'password')`, f.userID)
				c = f.login(t)
			case "expiry":
				mailSQL(t, f, `UPDATE account_tokens SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest(string(proof)))
				mailSQL(t, f, `UPDATE account_workflows SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 second'`)
				if err := store.Cleanup(ctx); err != nil {
					t.Fatal(err)
				}
			case "selfservice_off":
				if err := f.service.disableWorkflows(ctx, "current_verification"); err != nil {
					t.Fatal(err)
				}
			}
			_, err := prove(f, c, proof)
			code(t, err, "proof_invalid_or_expired")
			state, err := accountstate.Read(ctx, f.pool, f.userID, false)
			if err != nil || state.VerifiedEmailVersion != nil {
				t.Fatal("stale proof verified address")
			}
		})
	}
}

func TestVerificationOrdinaryQueueRestartRetriesAndStaleLease(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	issueVerification(t, f, c)
	var sent accountmail.Message
	_, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
		sent = m
		return errors.New("untrusted SMTP body")
	}))
	if err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	var state string
	var attempts int
	if err = f.pool.QueryRow(ctx, `SELECT payload,state,attempts FROM account_mail_outbox`).Scan(&sealed, &state, &attempts); err != nil || state != "retrying" || attempts != 1 {
		t.Fatal("temporary failure lost committed mail")
	}
	proof := p.Secret(strings.TrimPrefix(sent.Link, f.config.Origin+"/email/confirm#token="))
	if !bytes.Contains(sealed, []byte(proof)) || !bytes.Contains(sealed, []byte("profile@example.test")) {
		t.Fatal("ordinary mail payload missing")
	}
	mailSQL(t, f, `UPDATE account_mail_outbox SET next_attempt_at=clock_timestamp()`)
	worker, _ := accountmail.NewStore(f.pool, f.config.Origin)

	if got := dispatchVerification(t, worker); got != proof {
		t.Fatal("restore changed committed mail proof")
	}
	// A crashed accepted-then-unrecorded attempt is redelivered after its lease.
	allowMail(t, f)
	issueVerification(t, f, c)
	mailSQL(t, f, `UPDATE account_mail_outbox SET state='leased',lease_id=$1,lease_until=clock_timestamp()-interval '1 second',attempts=1 WHERE state='queued'`, string(p.CorrelationID()))
	proof = dispatchVerification(t, worker)
	_, err = prove(f, c, proof)
	if err != nil {
		t.Fatal(err)
	}
	// Lifecycle cancellation during a live dispatch fences the stale finish.
	mailSQL(t, f, `UPDATE users SET email='changed@example.test' WHERE id=$1`, f.userID)
	mailSQL(t, f, `UPDATE users SET email='profile@example.test' WHERE id=$1`, f.userID)
	allowMail(t, f)
	issueVerification(t, f, c)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, e := worker.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error { sent = m; close(entered); <-release; return nil }))
		done <- e
	}()
	<-entered
	mailSQL(t, f, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID)
	close(release)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if err = f.pool.QueryRow(ctx, `SELECT state FROM account_mail_outbox ORDER BY created_at DESC LIMIT 1`).Scan(&state); err != nil || state != "cancelled" {
		t.Fatal("stale worker revived cancelled mail")
	}
}

// A refused email fails at once. One that fails for a passing reason is
// tried again until a retry would come after it expires; the last error
// is kept, and each give-up is counted.
func TestVerificationPermanentAndBoundedSMTPFailure(t *testing.T) {
	for _, permanent := range []bool{false, true} {
		t.Run(map[bool]string{false: "temporary", true: "permanent"}[permanent], func(t *testing.T) {
			f, store := verificationSetup(t)
			ctx := context.Background()
			c := f.login(t)
			issueVerification(t, f, c)
			before := accountmail.FailedTotal()
			calls := 0
			fail := sendFunc(func(context.Context, accountmail.Message) error {
				calls++
				return &accountmail.DeliveryError{Permanent: permanent, Detail: "RCPT TO: 451 4.7.1 try later"}
			})
			for range 8 {
				if _, err := store.Step(ctx, fail); err != nil {
					t.Fatal(err)
				}
				mailSQL(t, f, `UPDATE account_mail_outbox SET next_attempt_at=clock_timestamp()`)
			}
			var state, lastError string
			var sealed []byte
			if !permanent {
				if err := f.pool.QueryRow(ctx, `SELECT state,last_error FROM account_mail_outbox`).Scan(&state, &lastError); err != nil ||
					calls != 8 || state != "retrying" || lastError != "RCPT TO: 451 4.7.1 try later" {
					t.Fatalf("after 8 passing failures: calls=%d state=%s last_error=%q err=%v", calls, state, lastError, err)
				}
				// The next retry would be an hour away, after the link expires.
				mailSQL(t, f, `UPDATE account_mail_outbox SET expires_at=clock_timestamp()+interval '10 minutes'`)
				if _, err := store.Step(ctx, fail); err != nil {
					t.Fatal(err)
				}
			}
			want := 9
			if permanent {
				want = 1
			}
			if calls != want {
				t.Fatalf("%d attempts, want %d", calls, want)
			}
			if err := f.pool.QueryRow(ctx, `SELECT state,payload,last_error FROM account_mail_outbox`).Scan(&state, &sealed, &lastError); err != nil ||
				state != "failed" || sealed != nil || lastError != "RCPT TO: 451 4.7.1 try later" {
				t.Fatal("terminal send failure retained secret or lost its error")
			}
			if accountmail.FailedTotal() != before+1 {
				t.Fatalf("give-ups counted: %d, want %d", accountmail.FailedTotal(), before+1)
			}
			account, err := f.service.OwnAccount(ctx, c.Token)
			if err != nil || account.Email.Verified || account.PendingEmail.MailStatus != "failed" {
				t.Fatal("send failure verified address or hid failure")
			}
		})
	}
}

// Mail that expires after failed attempts has failed; mail no worker ever
// tried has expired.
func TestExpiredMailIsFailedOnlyAfterAnAttempt(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	issueVerification(t, f, c)
	if _, err := store.Step(ctx, sendFunc(func(context.Context, accountmail.Message) error {
		return &accountmail.DeliveryError{Detail: "connecting to the relay: connection refused"}
	})); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,expires_at)
	 SELECT user_id,workflow_id,'request_waiting_notice','{}',expires_at FROM account_mail_outbox`)
	mailSQL(t, f, `UPDATE account_mail_outbox SET expires_at=created_at+interval '1 millisecond'`)
	before := accountmail.FailedTotal()
	if err := store.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Query(ctx, `SELECT purpose,state,error_category,payload IS NULL FROM account_mail_outbox ORDER BY purpose`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var purpose, state, category string
		var erased bool
		if err := rows.Scan(&purpose, &state, &category, &erased); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s %s %s %v", purpose, state, category, erased))
	}
	if want := []string{"current_verification failed smtp_temporary true", "request_waiting_notice expired none true"}; !slices.Equal(got, want) ||
		accountmail.FailedTotal() != before+1 {
		t.Fatalf("after cleanup: %v, give-ups %d", got, accountmail.FailedTotal()-before)
	}
}

// Request emails and access reminders leave the last part of the queue to
// a person's own account mail, so a burst of requests can't hold up resets.
func TestMailQueueKeepsRoomForAccountMail(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	workflow := issueVerification(t, f, c)
	mailSQL(t, f, `INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,expires_at)
	 SELECT $1,$2,'request_waiting_notice','{}',clock_timestamp()+interval '1 day' FROM generate_series(1,$3::int)`,
		f.userID, workflow.RequestID, accountmail.QueueLimit-200-1)
	enqueue := func(purpose string) error {
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		err = store.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: f.userID, WorkflowID: string(workflow.RequestID),
			Purpose: purpose, ExpiresAt: time.Now().Add(time.Hour)}, "profile@example.test", "")
		if err == nil {
			err = tx.Commit(ctx)
		}
		return err
	}
	for _, routine := range []string{accountmail.NoticeRequestWaiting, accountmail.NoticeRequestDecided, accountmail.NoticeAccessEnding} {
		if err := enqueue(routine); !errors.Is(err, accountmail.ErrQueueFull) {
			t.Fatalf("%s with 800 waiting: %v", routine, err)
		}
	}
	if err := enqueue("password_changed"); err != nil {
		t.Fatalf("a security notice with 800 waiting: %v", err)
	}
}

func TestVerificationProofSurvivesSignInConfigurationChange(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	f.service.config = f.config
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	c := f.login(t)
	issueVerification(t, f, c)
	proof := dispatchVerification(t, store)
	// Provider/configuration invalidation requires a new normal session, while
	// the identity/version-bound mailbox proof remains independent of it.
	mailSQL(t, f, `UPDATE account_sign_in_state SET revision=revision+1`)
	f.service, err = New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.service.ConfigureVerification(store)
	if _, err = f.service.OwnAccount(ctx, c.Token); err == nil {
		t.Fatal("configuration change kept the old session")
	}
	c = f.login(t)
	if _, err = prove(f, c, proof); err != nil {
		t.Fatal(err)
	}
	account, err := f.service.OwnAccount(ctx, c.Token)
	if err != nil || !account.Email.Verified {
		t.Fatal("current verification failed after a new sign-in")
	}
}

func TestMailStaleWorkerCannotReplaceSuccessorLease(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	issueVerification(t, f, c)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var oldProof p.Secret
	go func() {
		_, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
			oldProof = p.Secret(strings.TrimPrefix(m.Link, f.config.Origin+"/email/confirm#token="))
			close(entered)
			<-release
			return &accountmail.DeliveryError{Permanent: true}
		}))
		done <- err
	}()
	<-entered
	mailSQL(t, f, `UPDATE account_mail_outbox SET lease_until=clock_timestamp()-interval '1 second' WHERE state='leased'`)
	if got := dispatchVerification(t, store); got != oldProof {
		t.Fatal("successor changed the committed proof")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var state string
	var attempts int
	if err := f.pool.QueryRow(ctx, `SELECT state,attempts FROM account_mail_outbox`).Scan(&state, &attempts); err != nil || state != "accepted" || attempts != 2 {
		t.Fatal("stale worker overwrote successor outcome")
	}
	if _, err := prove(f, c, oldProof); err != nil {
		t.Fatal(err)
	}
}

func TestMailQueueCapacityRejectsWithoutPartialIssuance(t *testing.T) {
	f, _ := verificationSetup(t)
	ctx := context.Background()
	c := f.login(t)
	workflow := issueVerification(t, f, c)
	mailSQL(t, f, `WITH proof_rows AS (
	 INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,
	 authentication_version,lifecycle_version,sign_in_revision,expires_at)
	 SELECT sha256(n::text::bytea),security.user_id,$2,'current_verification',security.email_version,security.credential_version,
	 security.recovery_version,security.authentication_version,security.lifecycle_version,configuration.revision,clock_timestamp()+interval '1 hour'
	 FROM generate_series(1,999) n CROSS JOIN account_security_state security CROSS JOIN account_sign_in_state configuration
	 WHERE security.user_id=$1 RETURNING id,user_id,workflow_id,expires_at)
	 INSERT INTO account_mail_outbox(user_id,workflow_id,token_id,purpose,payload,expires_at)
	 SELECT user_id,workflow_id,id,'current_verification',decode(repeat('00',29),'hex'),expires_at FROM proof_rows`, f.userID, workflow.RequestID)
	mailSQL(t, f, `INSERT INTO users(username,display_name,email,uid_number,home_directory) VALUES('another_person','Another','another@example.test',30002,'/home/another')`)
	pre := f.preauth(t)
	other, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "another_person", Password: "  é 🔑 � correct  ", BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.service.RequestCurrentEmailVerification(ctx, other.Token, p.EmptyMutation{BrowserContext: f.browser(other.CSRFToken)})
	code(t, err, "temporarily_unavailable")
	var queued, partial int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE payload IS NOT NULL`).Scan(&queued); err != nil || queued != accountmail.QueueLimit {
		t.Fatal("queue bound violated")
	}
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_workflows w JOIN users u ON u.id=w.user_id WHERE username='another_person'`).Scan(&partial); err != nil || partial != 0 {
		t.Fatal("queue rejection left partial proof/workflow")
	}
}

func TestAdministratorVerificationEmailIsSentOnceAndKeepsThePassword(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := adminContext()
	before, err := accountstate.Read(context.Background(), f.pool, f.userID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.SendEmailVerification(ctx, f.userID); err != nil {
		t.Fatal("send:", err)
	}
	code(t, f.service.SendEmailVerification(ctx, f.userID), "state_changed")
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		if m.Recipient != "profile@example.test" || !strings.HasPrefix(m.Link, "https://accounts.example.test/email/confirm#token=") {
			t.Fatal("wrong verification recipient or link:", m.Recipient, m.Link)
		}
		return nil
	}))
	if err != nil || !did {
		t.Fatal("dispatch:", did, err)
	}
	var events int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE event_type='account_email.verification_requested'
		AND source='system' AND payload->>'by'='administrator'`).Scan(&events); err != nil || events != 1 {
		t.Fatal("not recorded:", events, err)
	}
	after, err := accountstate.Read(context.Background(), f.pool, f.userID, false)
	if err != nil || after.CredentialVersion != before.CredentialVersion || after.VerifiedEmailVersion != nil {
		t.Fatal("sending changed the password authority or verified early:", after, err)
	}
	allowMail(t, f)
	mailSQL(t, f, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1`, f.userID)
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	code(t, f.service.SendEmailVerification(ctx, f.userID), "state_changed")
}

func TestVerificationLinkVerifiesWithoutSigningIn(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	link := func() p.Secret {
		t.Helper()
		if err := f.service.SendEmailVerification(adminContext(), f.userID); err != nil {
			t.Fatal(err)
		}
		var proof p.Secret
		did, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
			proof = p.Secret(strings.TrimPrefix(m.Link, "https://accounts.example.test/email/confirm#token="))
			return nil
		}))
		if err != nil || !did || !p.ValidSecret(string(proof)) {
			t.Fatal("dispatch:", did, err)
		}
		return proof
	}
	check := func(token p.Secret) string {
		t.Helper()
		pre := f.preauth(t)
		out, err := f.service.VerifyEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: token, BrowserContext: f.browser(pre.CSRFToken)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	verified := func() bool {
		t.Helper()
		state, err := accountstate.Read(ctx, f.pool, f.userID, false)
		if err != nil {
			t.Fatal(err)
		}
		return state.VerifiedEmailVersion != nil
	}
	if got := check(p.Secret(strings.Repeat("A", 43))); got != "invalid" {
		t.Fatal("unknown link:", got)
	}
	proof := link()
	pre := f.preauth(t)
	_, err := f.service.VerifyEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(p.Secret(strings.Repeat("A", 43)))})
	code(t, err, "csrf_invalid")
	if verified() {
		t.Fatal("verified with a forged form")
	}
	if got := check(proof); got != "verified" || !verified() {
		t.Fatal("link did not verify:", got)
	}
	if got := check(proof); got != "verified" {
		t.Fatal("opening it again:", got)
	}

	// An expired link says so and verifies nothing.
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=NULL WHERE user_id=$1`, f.userID)
	allowMail(t, f)
	proof = link()
	mailSQL(t, f, `UPDATE account_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest(string(proof)))
	if got := check(proof); got != "expired" || verified() {
		t.Fatal("expired link:", got)
	}
}
