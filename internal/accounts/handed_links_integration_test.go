package accounts

import (
	"context"
	"strings"
	"testing"
	"time"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/change"
)

const linkPrefix = "https://accounts.example.test/reset-password#token="

// administrator adds a management administrator to act as, and returns the
// context management would pass: an authorized UI request by them.
func administrator(t *testing.T, f accountFixture) (context.Context, string) {
	t.Helper()
	var id string
	if err := f.pool.QueryRow(context.Background(), `INSERT INTO users(username,display_name,email,uid_number,home_directory)
		VALUES('admin_person','Admin Person','admin@example.test',30002,'/home/admin_person') RETURNING id::text`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return change.WithActor(change.WithSource(context.Background(), "ui"), id), id
}

func handLink(t *testing.T, f accountFixture, ctx context.Context) (p.Secret, time.Time, bool) {
	t.Helper()
	link, expires, notified, err := f.service.MakeResetLink(ctx, f.userID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, linkPrefix) {
		t.Fatalf("link %q is not the selfservice reset page", link)
	}
	return p.Secret(strings.TrimPrefix(link, linkPrefix)), expires, notified
}

func redeemHanded(f accountFixture, proof p.Secret) (*p.EnrollmentCredential, error) {
	pre, err := f.service.CreatePreauthentication(context.Background(), p.PreauthRequest{Origin: f.config.Origin})
	if err != nil {
		return nil, err
	}
	return f.service.RedeemEnrollmentProof(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
}

// A handed reset link is the set-password link of an emailed one, but it is
// only ever shown to the administrator, works once for 30 minutes, and
// proves nothing about the mailbox, so it confirms no address.
func TestHandedResetLinkIsSingleUseShortLivedAndConfirmsNothing(t *testing.T) {
	f, store := enrollmentSetup(t)
	ctx, adminID := administrator(t, f)
	before := time.Now()
	proof, expires, notified := handLink(t, f, ctx)
	if notified {
		t.Fatal("an unconfirmed address was told")
	}
	if expires.Before(before.Add(29*time.Minute)) || expires.After(time.Now().Add(31*time.Minute)) {
		t.Fatalf("expires %v, want 30 minutes", expires)
	}
	var delivery, madeBy, actor string
	var lifetime time.Duration
	var leaked bool
	err := f.pool.QueryRow(context.Background(), `SELECT workflow.delivery,workflow.made_by::text,workflow.expires_at-workflow.created_at,
		(SELECT actor_user_id::text FROM audit_events WHERE event_type='account_reset_link.made' AND payload->>'workflow_id'=workflow.id::text AND payload->>'notice'='none' AND source='ui'),
		EXISTS(SELECT 1 FROM account_mail_outbox) OR EXISTS(SELECT 1 FROM audit_events WHERE payload::text LIKE '%'||$2||'%')
		FROM account_workflows workflow JOIN account_tokens token ON token.workflow_id=workflow.id AND token.token_hash=sha256($3::bytea)
		WHERE workflow.user_id=$1 AND workflow.purpose='enrollment'`, f.userID, string(proof), []byte(proof)).Scan(&delivery, &madeBy, &lifetime, &actor, &leaked)
	if err != nil || delivery != "handed" || madeBy != adminID || lifetime < HandedLinkLifetime || lifetime > HandedLinkLifetime+5*time.Second || actor != adminID || leaked {
		t.Fatalf("handed link record: %s %s %v %s leaked=%v %v", delivery, madeBy, lifetime, actor, leaked, err)
	}

	credential, err := redeemHanded(f, proof)
	if err != nil {
		t.Fatal("handed link refused:", err)
	}
	var confirmed bool
	var opened int
	if err := f.pool.QueryRow(context.Background(), `SELECT verified_email_version IS NOT NULL,(SELECT count(*) FROM audit_events WHERE event_type='account_reset_link.opened')
		FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&confirmed, &opened); err != nil || confirmed || opened != 1 {
		t.Fatalf("opening a handed link confirmed the address (%v), opened events %d: %v", confirmed, opened, err)
	}
	_, err = redeemHanded(f, proof)
	code(t, err, "proof_invalid_or_expired")
	if _, err := f.service.CompleteEnrollment(context.Background(), credential.Token, completion(t, f, credential)); err != nil {
		t.Fatal("setting the password through a handed link:", err)
	}
	if err := f.pool.QueryRow(context.Background(), `SELECT verified_email_version IS NOT NULL FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&confirmed); err != nil || confirmed {
		t.Fatal("completing a handed link confirmed the address", err)
	}
	if did, err := store.Step(context.Background(), sendFunc(func(context.Context, accountmail.Message) error {
		t.Fatal("a handed link was emailed")
		return nil
	})); did || err != nil {
		t.Fatal(did, err)
	}

	// Past its 30 minutes it is expired.
	proof, _, _ = handLink(t, f, ctx)
	mailSQL(t, f, `UPDATE account_workflows SET created_at=created_at-interval '31 minutes',expires_at=expires_at-interval '31 minutes' WHERE user_id=$1 AND ended_at IS NULL AND purpose='enrollment'`, f.userID)
	mailSQL(t, f, `UPDATE account_tokens SET created_at=created_at-interval '31 minutes',expires_at=expires_at-interval '31 minutes' WHERE user_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, f.userID)
	pre := f.preauth(t)
	if status, err := f.service.LinkStatus(context.Background(), pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)}); err != nil || status.State != "expired" {
		t.Fatalf("an old handed link: %+v %v", status, err)
	}
	_, err = redeemHanded(f, proof)
	code(t, err, "proof_invalid_or_expired")

	// A new link replaces an unused one, emailed or handed.
	first, _, _ := handLink(t, f, ctx)
	second, _, _ := handLink(t, f, ctx)
	_, err = redeemHanded(f, first)
	code(t, err, "proof_invalid_or_expired")
	invite(t, f)
	_, err = redeemHanded(f, second)
	code(t, err, "proof_invalid_or_expired")
	third, _, _ := handLink(t, f, ctx)
	if n := mailCount(t, f, `SELECT count(*) FROM account_mail_outbox WHERE purpose='enrollment' AND state='cancelled' AND payload IS NULL`); n != 1 {
		t.Fatalf("the replaced emailed link wasn't cancelled: %d", n)
	}
	if _, err := redeemHanded(f, third); err != nil {
		t.Fatal(err)
	}
}

// The handed link is the way back for people whose self-service reset is
// off and for people without a usable address; a confirmed address hears,
// without the link, that it was made, even once the link is used.
func TestHandedResetLinkWorksForBlockedPeopleAndNotifiesTheirMailbox(t *testing.T) {
	f, store := enrollmentSetup(t)
	ctx, _ := administrator(t, f)
	blockReset(t, f)
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	code(t, f.service.SendPasswordSetup(adminContext(), f.userID), "self_service_reset_off")
	proof, _, notified := handLink(t, f, ctx)
	if !notified {
		t.Fatal("the confirmed address wasn't told")
	}
	credential, err := redeemHanded(f, proof)
	if err != nil {
		t.Fatal("a blocked person's handed link:", err)
	}
	if _, err := f.service.CompleteEnrollment(context.Background(), credential.Token, completion(t, f, credential)); err != nil {
		t.Fatal(err)
	}
	var message accountmail.Message
	did, err := store.Step(context.Background(), sendFunc(func(_ context.Context, m accountmail.Message) error {
		message = m
		return nil
	}))
	if err != nil || !did || message.Purpose != accountmail.NoticeResetLink || message.Link != "" || message.Recipient != "profile@example.test" ||
		message.MadeBy != "Admin Person, admin_person" || strings.Contains(message.Link+message.MadeBy, string(proof)) {
		t.Fatalf("notice after the link was used: %+v %v", message, err)
	}

	// No usable address: the link still works, and nobody is emailed.
	mailSQL(t, f, `UPDATE users SET email='ü@example.test' WHERE id=$1`, f.userID)
	proof, _, notified = handLink(t, f, ctx)
	if notified {
		t.Fatal("an unusable address was told")
	}
	if _, err := redeemHanded(f, proof); err != nil {
		t.Fatal("a handed link without an address:", err)
	}
	if did, err := store.Step(context.Background(), sendFunc(func(context.Context, accountmail.Message) error { return nil })); did || err != nil {
		t.Fatal("mail without an address", did, err)
	}
}
