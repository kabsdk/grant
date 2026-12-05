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
	// Alice's entry holds the password of a person in Grant.
	if status.FoundPeople != 1 || !slices.Equal(status.FoundPeopleEntries, []string{userDN("alice")}) {
		t.Fatalf("people among the found entries: %d %v", status.FoundPeople, status.FoundPeopleEntries)
	}

	found := func() string {
		t.Helper()
		status, err := app.LDAPReconcilerStatus(ctx)
		if err != nil || !strings.Contains(status.FoundDirectory, runner.config.URL) {
			t.Fatalf("found in %q: %v", status.FoundDirectory, err)
		}
		return status.FoundDirectory
	}
	// Agreeing to a list other than the one sync last found is refused.
	if err := app.ConfirmLDAPSyncStart(ctx, 3, found()); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("agreement to 3 of 4 entries: %v", err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 4, "ldaps://another.example.test"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("agreement for another directory: %v", err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 4, found()); err != nil {
		t.Fatal(err)
	}
	// Grant's settings now name another directory with as many entries: the
	// agreement was for the old one.
	url := runner.config.URL
	runner.config.URL = "ldaps://another.example.test"
	runner.runOnce(ctx, "periodic")
	if start, err := app.LDAPSyncStart(ctx); err != nil || start.Started || start.ConfirmedEntries != 0 || len(directory.calls) != 0 {
		t.Fatalf("an agreement for another directory was used: %+v calls=%v err=%v", start, directory.calls, err)
	}
	runner.config.URL = url
	runner.runOnce(ctx, "periodic")
	if err := app.ConfirmLDAPSyncStart(ctx, 4, found()); err != nil {
		t.Fatal(err)
	}
	// More turned up before the next run: the agreement no longer covers
	// what would be deleted, so it is withdrawn.
	directory.users["latecomer"] = observedPerson("latecomer", 12346)
	runner.runOnce(ctx, "periodic")
	if start, err := app.LDAPSyncStart(ctx); err != nil || start.Started || start.ConfirmedEntries != 0 || len(directory.calls) != 0 {
		t.Fatalf("an outdated agreement was used: %+v calls=%v err=%v", start, directory.calls, err)
	}

	if err := app.ConfirmLDAPSyncStart(ctx, 5, found()); err != nil {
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
	// The deleted entries' numbers may still own files: they are not given
	// out again.
	if bob, err := app.CreateUser(ctx, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"}); err != nil || bob.UIDNumber != 12347 {
		t.Fatalf("the next UID after the deleted entries' 12346: %d %v", bob.UIDNumber, err)
	}
	var confirmed, started int
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='ldap_sync.takeover_confirmed'),
		count(*) FILTER (WHERE event_type='ldap_sync.started') FROM audit_events`).Scan(&confirmed, &started); err != nil || confirmed != 3 || started != 1 {
		t.Fatalf("history: confirmed=%d started=%d err=%v", confirmed, started, err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 0, ""); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("agreement after sync started: %v", err)
	}

	// From now on Grant owns its bases and asks nobody.
	directory.users["intruder"] = observedPerson("intruder", 12347)
	runner.runOnce(ctx, "periodic")
	if _, kept := directory.users["intruder"]; kept {
		t.Fatal("a started Grant kept an entry it doesn't know")
	}
}

// A started sync owns its bases only in the directory it started in, with its
// entries named as they were then. Changing the username attribute renames
// every DN Grant made, so the old entries would look like strangers' and go,
// passwords and all; sync stops instead. Changed back, it carries on.
func TestSyncStopsWhenTheDirectoryChanges(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	if _, err := app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	directory := newFakeDirectory()
	runner := runnerFor(app, directory)
	started := func() application.LDAPSyncStart {
		t.Helper()
		start, err := app.LDAPSyncStart(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return start
	}
	events := func(kind string) (n int) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1`, kind).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	runner.runOnce(ctx, "startup")
	first := started()
	if _, wrote := directory.users["alice"]; !first.Started || !strings.Contains(first.StartedDirectory, "names uid, cn") || !wrote {
		t.Fatalf("sync did not start where it wrote: %+v", first)
	}
	// A sync that started before Grant recorded where takes the directory it
	// reads as its own.
	if _, err := conn.Exec(ctx, `UPDATE ldap_reconciler_state SET started_directory=''`); err != nil {
		t.Fatal(err)
	}
	runner.runOnce(ctx, "periodic")
	if start := started(); !start.Started || start.StartedDirectory != first.StartedDirectory {
		t.Fatalf("an older start was not given its directory: %+v", start)
	}

	calls := len(directory.calls)
	runner.config.UsernameAttribute = "cn"
	runner.runOnce(ctx, "periodic")
	if status, _, _ := lastRun(t, conn); status != "waiting" || started().Started || len(directory.calls) != calls || events("ldap_sync.stopped") != 1 {
		t.Fatalf("a changed username attribute: status=%s start=%+v calls=%v", status, started(), directory.calls[calls:])
	}
	if _, kept := directory.users["alice"]; !kept {
		t.Fatal("alice's entry went when the username attribute changed")
	}

	runner.config.UsernameAttribute = "uid"
	runner.runOnce(ctx, "periodic")
	_, kept := directory.users["alice"]
	if status, _, _ := lastRun(t, conn); status != "succeeded" || !started().Started || events("ldap_sync.resumed") != 1 || !kept {
		t.Fatalf("changed back: status=%s start=%+v resumed=%d", status, started(), events("ldap_sync.resumed"))
	}
	for _, call := range directory.calls[calls:] {
		if strings.HasPrefix(call, "delete ") {
			t.Fatalf("sync deleted %s around the change", call)
		}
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

// While another Grant's run holds the lock, a scheduled run leaves it to
// that one, and a run a root owner asked for waits and then runs.
func TestRequestedRunWaitsForAnotherInstance(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	runner := runnerFor(app, newFakeDirectory())
	runner.lockRetry = 20 * time.Millisecond
	runs := func() (n int, trigger string) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT count(*),COALESCE(max(trigger),'') FROM ldap_reconciliation_runs`).Scan(&n, &trigger); err != nil {
			t.Fatal(err)
		}
		return n, trigger
	}
	other, acquired, err := app.TryAcquireLDAPReconciliation(ctx)
	if err != nil || !acquired {
		t.Fatalf("the other instance's lock: %t %v", acquired, err)
	}
	runner.runOnce(ctx, "periodic")
	if n, _ := runs(); n != 0 {
		t.Fatalf("a scheduled run ran beside another instance's: %d runs", n)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runner.runOnce(ctx, "requested")
	}()
	time.Sleep(200 * time.Millisecond)
	if n, _ := runs(); n != 0 {
		t.Fatalf("a requested run ran beside another instance's: %d runs", n)
	}
	other.Close()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the requested run never ran")
	}
	if n, trigger := runs(); n != 1 || trigger != "requested" {
		t.Fatalf("after the other run: %d runs, trigger %q", n, trigger)
	}
}

// A database older than the directory, as after restoring a backup, would
// undo the directory's later changes and delete the entries made since: sync
// stops until a root owner agrees, then goes on from the database, without
// deleting what the database knows.
func TestSyncStopsForADatabaseOlderThanTheDirectory(t *testing.T) {
	app, conn := runnerFixture(t)
	ctx := context.Background()
	if _, err := app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	directory := newFakeDirectory()
	runner := runnerFor(app, directory)
	started := func() application.LDAPSyncStart {
		t.Helper()
		start, err := app.LDAPSyncStart(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return start
	}
	written := func() int64 {
		t.Helper()
		count, err := readSyncCount(ctx, directory, runner.config)
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	events := func(kind string) (n int) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1`, kind).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	runner.runOnce(ctx, "startup")
	if start := started(); !start.Started || start.Count != 1 || written() != 1 {
		t.Fatalf("the first run's count: %+v, directory %d", start, written())
	}
	runner.runOnce(ctx, "periodic")
	if start := started(); start.Count != 1 || written() != 1 {
		t.Fatalf("a run that changed nothing was counted: %+v, directory %d", start, written())
	}
	if _, err := app.CreateUser(ctx, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"}); err != nil {
		t.Fatal(err)
	}
	runner.runOnce(ctx, "periodic")
	if start := started(); start.Count != 2 || written() != 2 {
		t.Fatalf("bob's run: %+v, directory %d", start, written())
	}

	// A backup from before bob's run is restored. Since then the directory
	// also got carol, and alice a new shell.
	if _, err := conn.Exec(ctx, `UPDATE ldap_reconciler_state SET sync_count=1`); err != nil {
		t.Fatal(err)
	}
	directory.users["carol"] = observedPerson("carol", 12000)
	directory.users["alice"].Attributes["loginshell"] = []string{"/bin/zsh"}
	calls := len(directory.calls)
	for range 2 {
		runner.runOnce(ctx, "periodic")
	}
	status, err := app.LDAPReconcilerStatus(ctx)
	if err != nil || status.Started || !status.Behind || status.Status != "waiting" || status.FoundUsers != 1 || status.FoundGroups != 0 ||
		!slices.Equal(status.FoundEntries, []string{userDN("carol")}) || status.FoundChanges != 1 || status.FoundPeople != 0 {
		t.Fatalf("an older database: %+v %v", status, err)
	}
	if len(directory.calls) != calls || events("ldap_sync.behind") != 1 {
		t.Fatalf("an older database wrote %v; stopped %d times", directory.calls[calls:], events("ldap_sync.behind"))
	}

	if err := app.ConfirmLDAPSyncStart(ctx, 1, status.FoundDirectory); err != nil {
		t.Fatal(err)
	}
	runner.runOnce(ctx, "periodic")
	if runStatus, usersDeleted, _ := lastRun(t, conn); runStatus != "succeeded" || usersDeleted != 1 {
		t.Fatalf("the run after agreeing: %s, %d deleted", runStatus, usersDeleted)
	}
	_, carol := directory.users["carol"]
	if start := started(); !start.Started || start.Behind != 0 || start.Count != 3 || written() != 3 || carol ||
		directory.users["alice"].Attributes["loginshell"][0] != "/bin/bash" {
		t.Fatalf("after agreeing: %+v, directory %d, carol %v, alice %v", start, written(), carol, directory.users["alice"].Attributes)
	}
	for _, call := range directory.calls[calls:] {
		if call == "delete "+userDN("alice") || call == "delete "+userDN("bob") {
			t.Fatalf("sync deleted an entry the database knows: %s", call)
		}
	}

	// Restored again, and this time the directory only has alice's other
	// shell: agreeing deletes nothing, and sync goes on.
	if _, err := conn.Exec(ctx, `UPDATE ldap_reconciler_state SET sync_count=1`); err != nil {
		t.Fatal(err)
	}
	directory.users["alice"].Attributes["loginshell"] = []string{"/bin/zsh"}
	for range 2 {
		runner.runOnce(ctx, "periodic")
	}
	status, err = app.LDAPReconcilerStatus(ctx)
	if err != nil || !status.Behind || status.FoundUsers+status.FoundGroups != 0 || status.FoundChanges != 1 {
		t.Fatalf("a database behind with nothing to delete: %+v %v", status, err)
	}
	if err := app.ConfirmLDAPSyncStart(ctx, 0, status.FoundDirectory); err != nil {
		t.Fatalf("agreeing to delete nothing: %v", err)
	}
	runner.runOnce(ctx, "periodic")
	if start := started(); !start.Started || start.Behind != 0 || directory.users["alice"].Attributes["loginshell"][0] != "/bin/bash" {
		t.Fatalf("after agreeing to delete nothing: %+v, alice %v", start, directory.users["alice"].Attributes)
	}
}
