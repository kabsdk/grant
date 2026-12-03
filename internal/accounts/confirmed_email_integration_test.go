package accounts

import (
	"context"
	"strings"
	"testing"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
)

// otherPersonConfirms adds a second person who has confirmed address.
func otherPersonConfirms(t *testing.T, f accountFixture, address string) string {
	t.Helper()
	ctx := context.Background()
	var id string
	var confirmed bool
	if err := f.pool.QueryRow(ctx, `INSERT INTO users(username,display_name,surname,email,uid_number,home_directory)
		VALUES('other_person','Other person','Person',$1,30002,'/home/other_person') RETURNING id::text`, address).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT grant_confirm_email($1)`, id).Scan(&confirmed); err != nil || !confirmed {
		t.Fatal("other person's confirmation:", confirmed, err)
	}
	return id
}

func confirmed(t *testing.T, f accountFixture) bool {
	t.Helper()
	var verified bool
	if err := f.pool.QueryRow(context.Background(), `SELECT verified_email_version IS NOT NULL FROM account_security_state WHERE user_id=$1`, f.userID).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestAConfirmationLinkCantTakeAnAddressAnotherPersonConfirmed(t *testing.T) {
	f, store := verificationSetup(t)
	ctx := context.Background()
	other := otherPersonConfirms(t, f, "Profile@Example.test")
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
	open := func() (string, error) {
		pre := f.preauth(t)
		return f.service.VerifyEmailFromLink(ctx, pre.Token, p.LimitedProof{Token: proof, BrowserContext: f.browser(pre.CSRFToken)})
	}
	_, err = open()
	code(t, err, "email_in_use")
	if confirmed(t, f) {
		t.Fatal("confirmed an address another person had confirmed")
	}
	// Refusing changed nothing, so the link works once the address is free.
	mailSQL(t, f, `UPDATE users SET email='other@example.test' WHERE id=$1`, other)
	if out, err := open(); err != nil || out != "verified" || !confirmed(t, f) {
		t.Fatal("link after the address became free:", out, err)
	}
}

func TestAnEmailChangeCantTakeAnAddressAnotherPersonConfirmed(t *testing.T) {
	f, store := emailSetup(t)
	otherPersonConfirms(t, f, "taken@example.test")
	before := confirmed(t, f)
	c := f.login(t)
	request := requestChange(t, f, c, "taken@example.test")
	proof, previous := dispatchChange(t, store, false)
	if _, err := prove(f, c, proof); err != nil {
		t.Fatal(err)
	}
	approvePrevious(t, f, previous)
	_, err := activate(f, c, request.RequestID)
	code(t, err, "email_in_use")
	var email string
	if err := f.pool.QueryRow(context.Background(), `SELECT email FROM users WHERE id=$1`, f.userID).Scan(&email); err != nil || email != "profile@example.test" {
		t.Fatal("the refused change was saved:", email, err)
	}
	if confirmed(t, f) != before {
		t.Fatal("the refused change altered the old address's confirmation")
	}
}

func TestASetPasswordLinkLeavesATakenAddressUnconfirmed(t *testing.T) {
	f, store := enrollmentSetup(t)
	otherPersonConfirms(t, f, "profile@example.test")
	invite(t, f)
	if c := redeemInvitation(t, f, dispatchInvitation(t, store)); c == nil {
		t.Fatal("the person couldn't go on to set a password")
	}
	if confirmed(t, f) {
		t.Fatal("the set-password link confirmed a taken address")
	}
}
