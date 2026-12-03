package ldapreconcile

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	grantpostgres "grant/internal/postgres"
	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
)

// runnerFixture is a Grant on its own throwaway database, as migrations
// leave it: it has never synced.
func runnerFixture(t *testing.T) (*application.Service, *pgx.Conn) {
	t.Helper()
	databaseURL := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close(ctx) })
	if !strings.HasSuffix(admin.Config().Database, "_test") {
		t.Fatal("runner check requires disposable test storage")
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("grant_runner_%x_test", suffix)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)") })
	target, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	target.Path = "/" + name
	if err := grantpostgres.Migrate(ctx, target.String()); err != nil {
		t.Fatal(err)
	}
	app, err := application.New(ctx, target.String(), change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	conn, err := pgx.Connect(ctx, target.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close(ctx) })
	return app, conn
}

func runnerFor(app *application.Service, directory *fakeDirectory) *Runner {
	config := testConfig()
	config.RunTimeout = 30 * time.Second
	runner := NewRunner(app, config)
	runner.connector = func(context.Context, Config) (Directory, error) { return directory, nil }
	return runner
}

func lastRun(t *testing.T, conn *pgx.Conn) (status string, usersDeleted, groupsDeleted int) {
	t.Helper()
	if err := conn.QueryRow(context.Background(), `SELECT status,users_deleted,groups_deleted FROM ldap_reconciliation_runs
		ORDER BY started_at DESC,id DESC LIMIT 1`).Scan(&status, &usersDeleted, &groupsDeleted); err != nil {
		t.Fatal(err)
	}
	return status, usersDeleted, groupsDeleted
}

func TestDisplayStatusFailureDoesNotFailSuccessfulLDAPSync(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	if _, err := app.CreateUser(ctx, application.CreateUser{Username: "projection_person", DisplayName: "Projection", Email: "projection@example.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `CREATE FUNCTION reject_projection() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected display status failure'; END; $$;
		CREATE TRIGGER reject_projection BEFORE INSERT OR UPDATE ON account_directory_projection
		FOR EACH ROW EXECUTE FUNCTION reject_projection()`); err != nil {
		t.Fatal(err)
	}
	directory := newFakeDirectory()
	runnerFor(app, directory).runOnce(ctx, "startup")
	var status string
	var errors int
	if err := conn.QueryRow(ctx, `SELECT status,error_count FROM ldap_reconciliation_runs ORDER BY started_at DESC LIMIT 1`).Scan(&status, &errors); err != nil || status != "succeeded" || errors != 0 {
		t.Fatalf("display-only failure changed LDAP outcome: %s errors=%d %v", status, errors, err)
	}
	if user, exists := directory.users["projection_person"]; !exists || len(user.Attributes["mail"]) != 1 || user.Attributes["mail"][0] != "projection@example.test" {
		t.Fatal("LDAP user/email were not actually written")
	}
	// The bases were empty, so Grant started by itself.
	if start, err := app.LDAPSyncStart(ctx); err != nil || !start.Started {
		t.Fatalf("sync did not start on an empty directory: %+v %v", start, err)
	}
}

// A Grant that has never synced cannot tell a directory it should take over
// from a wrong or empty database, so it deletes nothing until a root owner
// has agreed to exactly what it found.
func TestNeverSyncedGrantWaitsForARootOwner(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	if _, err := app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	directory := newFakeDirectory()
	// What was there before, including an entry with the name of a Grant
	// user: none of it is Grant's.
	directory.users["alice"] = observedPerson("alice", 10000)
	directory.users["legacy"] = observedPerson("legacy", 12345)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), userDN("legacy"))
	directory.groups["staff"] = observedGroup("staff", 500, userDN("legacy"))
	runner := runnerFor(app, directory)

	runner.runOnce(ctx, "startup")
	if status, _, _ := lastRun(t, conn); status != "waiting" || len(directory.calls) != 0 {
		t.Fatalf("a never-synced Grant wrote to a directory with entries: status=%s calls=%v", status, directory.calls)
	}
	status, err := app.LDAPReconcilerStatus(ctx)
	if err != nil || status.Started || status.Status != "waiting" || status.FoundUsers != 2 || status.FoundGroups != 2 ||
		len(status.FoundEntries) != 4 || status.FoundEntries[0] != userDN("alice") || status.ConfirmedEntries != 0 {
		t.Fatalf("status=%+v err=%v", status, err)
	}

	// Agreeing to a list other than the one sync last found is refused.
	if err := app.ConfirmLDAPSyncStart(ctx, 3); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("agreement to 3 of 4 entries: %v", err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 4); err != nil {
		t.Fatal(err)
	}
	// More turned up before the next run: the agreement no longer covers
	// what would be deleted, so it is withdrawn.
	directory.users["latecomer"] = observedPerson("latecomer", 12346)
	runner.runOnce(ctx, "periodic")
	if start, err := app.LDAPSyncStart(ctx); err != nil || start.Started || start.ConfirmedEntries != 0 || len(directory.calls) != 0 {
		t.Fatalf("an outdated agreement was used: %+v calls=%v err=%v", start, directory.calls, err)
	}

	if err := app.ConfirmLDAPSyncStart(ctx, 5); err != nil {
		t.Fatal(err)
	}
	select {
	case <-app.LDAPSyncWake():
	default:
		t.Fatal("agreeing did not ask sync to run now")
	}
	runner.runOnce(ctx, "periodic")
	runStatus, usersDeleted, groupsDeleted := lastRun(t, conn)
	if runStatus != "succeeded" || usersDeleted != 3 || groupsDeleted != 2 {
		t.Fatalf("run after agreement: status=%s users_deleted=%d groups_deleted=%d", runStatus, usersDeleted, groupsDeleted)
	}
	// alice's old entry went too: Grant made hers anew rather than take the
	// old one over. Besides hers, there is only the sign-in timing entry.
	deleted, added := slices.Index(directory.calls, "delete "+userDN("alice")), slices.Index(directory.calls, "add "+userDN("alice"))
	if _, timing := directory.users[timingName]; !timing || len(directory.users) != 2 || deleted < 0 || added < deleted {
		t.Fatalf("users after starting = %+v calls=%v", directory.users, directory.calls)
	}
	if _, kept := directory.groups["staff"]; kept || len(directory.groups["g_iam_user"].Members) != 1 {
		t.Fatalf("groups after starting = %+v", directory.groups)
	}
	if start, err := app.LDAPSyncStart(ctx); err != nil || !start.Started || start.ConfirmedEntries != 0 {
		t.Fatalf("sync did not start: %+v %v", start, err)
	}
	var confirmed, started int
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='ldap_sync.takeover_confirmed'),
		count(*) FILTER (WHERE event_type='ldap_sync.started') FROM audit_events`).Scan(&confirmed, &started); err != nil || confirmed != 2 || started != 1 {
		t.Fatalf("history: confirmed=%d started=%d err=%v", confirmed, started, err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 0); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("agreement after sync started: %v", err)
	}

	// From now on Grant owns its bases and asks nobody.
	directory.users["intruder"] = observedPerson("intruder", 12347)
	runner.runOnce(ctx, "periodic")
	if _, kept := directory.users["intruder"]; kept {
		t.Fatal("a started Grant kept an entry it doesn't know")
	}
}

// Each start of Grant gives the sign-in timing entry one new password, at its
// first run, so the entry's hash follows the directory's storage scheme.
func TestRunnerGivesTheSignInTimingEntryANewPasswordOncePerStart(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	directory := newFakeDirectory()
	passwordsSet := func() int {
		return len(slices.DeleteFunc(slices.Clone(directory.calls), func(call string) bool { return call != "set password "+timingDN }))
	}
	runner := runnerFor(app, directory)
	runner.runOnce(ctx, "startup")
	if status, _, _ := lastRun(t, conn); status != "succeeded" || !isSignInTimingEntry(directory.users[timingName]) || passwordsSet() != 1 {
		t.Fatalf("first run: status=%s calls=%v", status, directory.calls)
	}
	runner.runOnce(ctx, "periodic")
	runner.runOnce(ctx, "periodic")
	if passwordsSet() != 1 {
		t.Fatalf("later runs set the password again: %v", directory.calls)
	}
	restarted := runnerFor(app, directory)
	restarted.runOnce(ctx, "startup")
	restarted.runOnce(ctx, "periodic")
	if passwordsSet() != 2 {
		t.Fatalf("a restart did not set exactly one new password: %v", directory.calls)
	}
}
