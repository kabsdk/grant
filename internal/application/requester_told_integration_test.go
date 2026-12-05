package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// noNotices is mail set up, for code that only asks whether it is.
type noNotices struct{ application.AccessNotices }

// A requester is told of a decision only when mail is set up and their
// address is confirmed, the same rule the decision's email follows.
func TestARequesterIsToldOnlyWhenMailCanReachThem(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	admin := as(bootstrapApprover(t, f))
	bob, err := app.CreateUser(admin, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"})
	mustAllow(t, "create bob", err)
	told := func(want bool, when string) {
		t.Helper()
		if got, err := app.RequesterTold(ctx, bob.ID); err != nil || got != want {
			t.Errorf("%s: told %t, want %t (%v)", when, got, want, err)
		}
	}
	confirm := func() {
		if _, err := f.pool.Exec(ctx, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, bob.ID); err != nil {
			t.Fatal(err)
		}
	}
	told(false, "no mail, unconfirmed address")
	confirm()
	told(false, "no mail, confirmed address")
	app.ConfigureAccessNotices(noNotices{})
	told(true, "mail, confirmed address")
	if _, err := f.pool.Exec(ctx, `UPDATE account_security_state SET verified_email_version=NULL WHERE user_id=$1`, bob.ID); err != nil {
		t.Fatal(err)
	}
	told(false, "mail, unconfirmed address")
	confirm()
	if _, err := f.pool.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1`, bob.ID); err != nil {
		t.Fatal(err)
	}
	told(false, "mail, disabled")
}
