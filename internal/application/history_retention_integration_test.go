package application_test

import (
	"context"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// History keeps sign-in events for a set time and everything else for
// good: the database refuses to change or delete the rest. A person's last
// sign-in outlives the events.
func TestHistoryIsAppendOnlyButSignInEventsExpire(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	audited := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminPassword := "correctly-long-history-password"
	if err := audited.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	person, err := audited.CreateUser(ctx, application.CreateUser{Username: "kept_person", DisplayName: "Kept Person", Email: "kept@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := audited.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"kept_person": "kept-person-fixture-password"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := audited.SignIn(ctx, application.PasswordAttempt{Username: "kept_person", Password: "kept-person-fixture-password", Address: "192.0.2.44"}); err != nil {
		t.Fatal(err)
	}
	if _, err := audited.SignIn(ctx, application.PasswordAttempt{Username: "kept_person", Password: "a wrong guess", Address: "192.0.2.45"}); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatal("a wrong password:", err)
	}
	// Management's sign-in events carry the visitor's address.
	var addresses []string
	rows, err := f.pool.Query(ctx, `SELECT payload->>'client_ip' FROM audit_events WHERE event_type IN ('web_session.created','ldap_login.failed') ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			t.Fatal(err)
		}
		addresses = append(addresses, address)
	}
	if strings.Join(addresses, " ") != "192.0.2.44 192.0.2.45" {
		t.Fatalf("addresses on sign-in events: %v", addresses)
	}

	for _, statement := range []string{
		`UPDATE audit_events SET payload='{}' WHERE event_type='user.created'`,
		`DELETE FROM audit_events WHERE event_type='user.created'`,
		`UPDATE audit_event_entities SET display_name='Someone else' WHERE entity_id='` + person.ID + `'`,
		`DELETE FROM audit_event_entities WHERE entity_id='` + person.ID + `' AND audit_event_id IN (SELECT id FROM audit_events WHERE event_type='user.created')`,
	} {
		if _, err := f.pool.Exec(ctx, statement); err == nil || !strings.Contains(err.Error(), "history is append-only") {
			t.Fatalf("%s: %v", statement, err)
		}
	}

	// Recent sign-in events stay; old ones go, and only they.
	if n, err := audited.PruneSignInHistory(ctx, 90); err != nil || n != 0 {
		t.Fatalf("pruned %d recent events: %v", n, err)
	}
	var before int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE NOT grant_sign_in_event(event_type)`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	// The trigger lets nothing backdate events, so a zero-day period stands
	// in for 90 days passing.
	if _, err := f.pool.Exec(ctx, `SELECT pg_sleep(0.01)`); err != nil {
		t.Fatal(err)
	}
	n, err := audited.PruneSignInHistory(ctx, 0)
	if err != nil || n != 2 {
		t.Fatalf("pruned %d sign-in events: %v", n, err)
	}
	var after, signIns int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT grant_sign_in_event(event_type)),count(*) FILTER (WHERE grant_sign_in_event(event_type)) FROM audit_events`).
		Scan(&after, &signIns); err != nil || after != before || signIns != 0 {
		t.Fatalf("other events %d → %d, sign-in events left %d: %v", before, after, signIns, err)
	}
	facts, err := audited.PersonSignIn(ctx, person.ID)
	if err != nil || facts.LastSignIn == nil || facts.LastSignInWhere != "Management" {
		t.Fatalf("last sign-in after pruning: %+v %v", facts, err)
	}
}

// Pseudonymising a retired person replaces their names in Grant and in its
// history, frees the username, and stops them being restored.
func TestPseudonymiseReplacesARetiredPersonsNames(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	audited := application.NewWithPool(f.pool, change.PostgresRecorder{})
	person, err := audited.CreateUser(ctx, application.CreateUser{Username: "leaving_person", DisplayName: "Leaving Person", Email: "leaving@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	cli := change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
	if _, err := audited.PseudonymiseRetiredPerson(cli, "leaving_person"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("pseudonymised an active person:", err)
	}
	status := "retired"
	if _, err := audited.PatchUser(ctx, application.UserPatch{ID: person.ID, Status: &status, ExpectedRevision: person.Revision}); err != nil {
		t.Fatal(err)
	}
	pseudonym, err := audited.PseudonymiseRetiredPerson(cli, "leaving_person")
	if err != nil || !strings.HasPrefix(pseudonym, "retired_") {
		t.Fatalf("pseudonym %q: %v", pseudonym, err)
	}
	var username, display, email string
	var named int
	if err := f.pool.QueryRow(ctx, `SELECT username,display_name,email,(SELECT count(*) FROM audit_event_entities WHERE entity_id=users.id
		AND (canonical_name='leaving_person' OR display_name='Leaving Person')) FROM users WHERE id=$1`, person.ID).Scan(&username, &display, &email, &named); err != nil {
		t.Fatal(err)
	}
	if username != pseudonym || display != "Retired person" || email != pseudonym+"@retired.invalid" || named != 0 {
		t.Fatalf("after pseudonymising: %s %s %s, %d history entries still named", username, display, email, named)
	}
	again, err := audited.GetUser(ctx, person.ID)
	if err != nil {
		t.Fatal(err)
	}
	active := "active"
	if _, err := audited.PatchUser(ctx, application.UserPatch{ID: person.ID, Status: &active, ExpectedRevision: again.Revision}); !application.IsKind(err, application.KindImmutable) {
		t.Fatal("restored a pseudonymised person:", err)
	}
	if _, err := audited.CreateUser(ctx, application.CreateUser{Username: "leaving_person", DisplayName: "Someone New", Email: "new@example.test"}); err != nil {
		t.Fatal("the username isn't free:", err)
	}
}
