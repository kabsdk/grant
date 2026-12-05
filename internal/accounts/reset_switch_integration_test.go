package accounts

import (
	"context"
	"slices"
	"strings"
	"testing"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
)

// blockReset makes the fixture person a member, through an included group,
// of a group that turns self-service password reset off.
func blockReset(t *testing.T, f accountFixture) {
	t.Helper()
	mailSQL(t, f, `WITH sys AS (INSERT INTO groups(name,display_name,gid_number,self_service_password_reset)
		VALUES('g_sys_admin','System administrators',40001,false) RETURNING id),
	infra AS (INSERT INTO groups(name,display_name,gid_number) VALUES('g_infra_admin','Infrastructure administrators',40002) RETURNING id),
	edge AS (INSERT INTO group_grants(source_group_id,granted_group_id) SELECT infra.id,sys.id FROM infra,sys)
	INSERT INTO user_group_memberships(user_id,group_id) SELECT $1,id FROM infra`, f.userID)
}

func mailCount(t *testing.T, f accountFixture, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Forgot password sends a blocked person no link but a notice saying why,
// while the answer on the page stays the generic one, and at most one in 24
// hours. Others still get their link.
func TestForgotPasswordSendsBlockedPeopleANoticeNotALink(t *testing.T) {
	f, store := recoverySetup(t)
	blockReset(t, f)
	want := []string{"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"}
	for i := range 5 {
		requestReset(t, f, f.preauth(t), "profile_person", 1+i)
		processReset(t, f)
	}
	if n := mailCount(t, f, `SELECT count(*) FROM account_tokens WHERE purpose='recovery'`); n != 0 {
		t.Fatalf("a blocked person got %d reset links", n)
	}
	notices := func() (sent int) {
		t.Helper()
		for {
			did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
				if m.Link != "" || m.Purpose != accountmail.NoticeResetBlocked || m.Recipient != "profile@example.test" || !slices.Equal(m.BlockedBy, want) {
					t.Fatalf("wrong notice: %+v", m)
				}
				sent++
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			if !did {
				return sent
			}
		}
	}
	if sent := notices(); sent != 1 {
		t.Fatalf("%d notices for 5 requests, want 1 in 24 hours", sent)
	}
	if n := mailCount(t, f, `SELECT count(*) FROM audit_events WHERE event_type='account_recovery.refused' AND payload->>'reason'='self_service_reset_off' AND payload->>'groups'='g_sys_admin'`); n != 1 {
		t.Fatalf("%d refusals audited", n)
	}
	// A day later, asking sends one again.
	mailSQL(t, f, `UPDATE account_admission_buckets SET window_started_at=clock_timestamp()-interval '25 hours' WHERE scope='recovery_identifier'`)
	for i := range 2 {
		requestReset(t, f, f.preauth(t), "profile_person", 10+i)
		processReset(t, f)
	}
	if sent := notices(); sent != 1 {
		t.Fatalf("%d notices a day after the last, want 1", sent)
	}
	// The person sees the same reason in My account.
	account, err := f.service.OwnAccount(context.Background(), f.login(t).Token)
	if err != nil || !slices.Equal(account.PasswordResetBlockedBy, want) {
		t.Fatalf("My account: %v %v", account, err)
	}

	// Unblocked, the person gets a link again.
	mailSQL(t, f, `UPDATE groups SET self_service_password_reset=true`)
	if proof := startReset(t, f, store); !p.ValidSecret(string(proof)) {
		t.Fatal("no link once allowed")
	}
	if account, err := f.service.OwnAccount(context.Background(), f.login(t).Token); err != nil || len(account.PasswordResetBlockedBy) != 0 {
		t.Fatalf("My account once allowed: %v %v", account, err)
	}
}

// Without a confirmed address a blocked person gets nothing, as anyone
// does; a notice whose person is no longer blocked when it would be sent
// isn't sent, since asking again now sends a link.
func TestBlockedNoticeNeedsAConfirmedAddressAndAStillBlockedPerson(t *testing.T) {
	f, store := recoverySetup(t)
	blockReset(t, f)
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=NULL WHERE user_id=$1`, f.userID)
	requestReset(t, f, f.preauth(t), "profile_person", 1)
	processReset(t, f)
	if n := mailCount(t, f, `SELECT count(*) FROM account_mail_outbox`); n != 0 {
		t.Fatalf("an unconfirmed address got %d emails", n)
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	requestReset(t, f, f.preauth(t), "profile_person", 2)
	processReset(t, f)
	mailSQL(t, f, `UPDATE groups SET status='disabled' WHERE name='g_sys_admin'`)
	did, err := store.Step(context.Background(), sendFunc(func(context.Context, accountmail.Message) error {
		t.Fatal("a notice went to someone no longer blocked")
		return nil
	}))
	if err != nil || !did {
		t.Fatal(did, err)
	}
	if n := mailCount(t, f, `SELECT count(*) FROM account_mail_outbox WHERE purpose=$1 AND state='cancelled'`, accountmail.NoticeResetBlocked); n != 1 {
		t.Fatalf("stale notice not cancelled: %d", n)
	}
}

// A link that reached the mailbox before the person was blocked stops
// working, and so does one still waiting to be sent.
func TestLinksSentBeforeBlockingStopWorking(t *testing.T) {
	t.Run("recovery", func(t *testing.T) {
		f, store := recoverySetup(t)
		proof := startReset(t, f, store)
		blockReset(t, f)
		pre := f.preauth(t)
		status, err := f.service.LinkStatus(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
		if err != nil || status.State != "invalid" {
			t.Fatalf("link status of a blocked person: %+v %v", status, err)
		}
		_, err = f.service.RedeemRecoveryProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
		code(t, err, "proof_invalid_or_expired")
	})
	t.Run("reset session", func(t *testing.T) {
		f, store := recoverySetup(t)
		credential := redeemReset(t, f, startReset(t, f, store))
		blockReset(t, f)
		_, err := f.service.CompleteRecovery(context.Background(), credential.Token, resetCompletion(t, f, credential))
		code(t, err, "authentication_required")
	})
	t.Run("emailed set-password link", func(t *testing.T) {
		f, store := enrollmentSetup(t)
		invite(t, f)
		proof := dispatchInvitation(t, store)
		blockReset(t, f)
		pre := f.preauth(t)
		_, err := f.service.RedeemEnrollmentProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
		code(t, err, "proof_invalid_or_expired")
		code(t, f.service.SendPasswordSetup(adminContext(), f.userID), "self_service_reset_off")
	})
	t.Run("unsent link", func(t *testing.T) {
		f, store := recoverySetup(t)
		requestReset(t, f, f.preauth(t), "profile_person", 1)
		processReset(t, f)
		blockReset(t, f)
		did, err := store.Step(context.Background(), sendFunc(func(context.Context, accountmail.Message) error {
			t.Fatal("a link went out after the person was blocked")
			return nil
		}))
		if err != nil || !did {
			t.Fatal(did, err)
		}
		if n := mailCount(t, f, `SELECT count(*) FROM account_mail_outbox WHERE purpose='recovery' AND state='cancelled' AND payload IS NULL`); n != 1 {
			t.Fatalf("unsent link not cancelled: %d", n)
		}
	})
}

// Email confirmed says Forgot password can use the address only when it can:
// with reset on and no group turning it off for the person.
func TestConfirmedEmailPromisesResetOnlyWhenItWorks(t *testing.T) {
	f, store := recoverySetup(t)
	ctx := context.Background()
	open := func() string {
		t.Helper()
		mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=NULL WHERE user_id=$1`, f.userID)
		allowMail(t, f)
		if err := f.service.SendEmailVerification(adminContext(), f.userID); err != nil {
			t.Fatal(err)
		}
		var proof p.Secret
		if did, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
			proof = p.Secret(strings.TrimPrefix(m.Link, "https://accounts.example.test/email/confirm#token="))
			return nil
		})); err != nil || !did {
			t.Fatal("dispatch:", did, err)
		}
		pre := f.preauth(t)
		out, err := f.service.VerifyEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := open(); got != "verified_reset" {
		t.Fatal("reset on:", got)
	}
	blockReset(t, f)
	if got := open(); got != "verified" {
		t.Fatal("reset off for the person:", got)
	}
}
