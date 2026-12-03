package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
)

// An address is taken once a person confirms it, and not before: typing in
// someone's address must never stop its owner from confirming it.
func TestOnlyAConfirmedEmailAddressIsTaken(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	alice := f.user("alice")
	bob, err := f.app.CreateUser(ctx, application.CreateUser{Username: "bob", DisplayName: "bob", Email: "alice@example.test"})
	if err != nil {
		t.Fatal("an unconfirmed address was treated as taken:", err)
	}
	confirm := func(id string) bool {
		t.Helper()
		var confirmed bool
		if err := f.pool.QueryRow(ctx, `SELECT grant_confirm_email($1)`, id).Scan(&confirmed); err != nil {
			t.Fatal(err)
		}
		return confirmed
	}
	if !confirm(alice) {
		t.Fatal("Alice couldn't confirm her own address")
	}
	if confirm(bob.ID) {
		t.Fatal("Bob confirmed an address Alice had already confirmed")
	}

	_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "carol", DisplayName: "carol", Email: "Alice@Example.test"})
	if !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("a confirmed address was given to a new person: %v", err)
	}
	dave := f.user("dave")
	_, err = f.app.PatchUser(ctx, application.UserPatch{ID: dave, Email: ptr("alice@example.test"), ExpectedRevision: revisionOf(t, f, "users", dave)})
	if !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("a confirmed address was given to another person: %v", err)
	}
	// Bob keeps what he had, and can still be edited.
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: bob.ID, DisplayName: ptr("Bob"), ExpectedRevision: bob.Revision}); err != nil {
		t.Fatal("editing a person with an unconfirmed duplicate failed:", err)
	}

	// Changing Alice's address clears her confirmation, so Bob may confirm it.
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: alice, Email: ptr("alice.new@example.test"), ExpectedRevision: revisionOf(t, f, "users", alice)}); err != nil {
		t.Fatal(err)
	}
	if !confirm(bob.ID) {
		t.Fatal("the address stayed taken after Alice moved away from it")
	}
}
