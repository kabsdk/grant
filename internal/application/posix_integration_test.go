package application_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"grant/internal/application"
)

func TestUIDAndGIDNumbersAreAllocatedOnceAndKept(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	create := func(cmd application.CreateUser) (application.CreateUser, int, error) {
		if cmd.DisplayName == "" {
			cmd.DisplayName = cmd.Username
		}
		if (cmd.Kind == "" || cmd.Kind == application.UserKindPerson) && cmd.Email == "" {
			cmd.Email = cmd.Username + "@example.test"
		}
		user, err := f.app.CreateUser(ctx, cmd)
		return cmd, user.UIDNumber, err
	}
	for _, step := range []struct {
		cmd  application.CreateUser
		want int
	}{
		{application.CreateUser{Username: "alice"}, 10000},
		{application.CreateUser{Username: "bob"}, 10001},
		// An explicit number moves the counter forward past it...
		{application.CreateUser{Username: "carol", UIDNumber: 20000}, 20000},
		{application.CreateUser{Username: "dave"}, 20001},
		// ...but a lower explicit number does not move it back.
		{application.CreateUser{Username: "erin", UIDNumber: 15000}, 15000},
		{application.CreateUser{Username: "frank"}, 20002},
	} {
		if _, got, err := create(step.cmd); err != nil || got != step.want {
			t.Fatalf("%s: uid=%d err=%v, want %d", step.cmd.Username, got, err, step.want)
		}
	}
	if _, _, err := create(application.CreateUser{Username: "grace", UIDNumber: 20000}); !application.IsKind(err, application.KindDuplicate) || !strings.Contains(err.Error(), "UID number is already in use") {
		t.Fatalf("duplicate uid: %v", err)
	}
	for _, invalid := range []application.CreateUser{
		{Username: "heidi", UIDNumber: 65534}, {Username: "ivan", UIDNumber: 999},
		{Username: "judy", Kind: "robot"}, {Username: "mallory", LoginShell: "bash"},
	} {
		if _, _, err := create(invalid); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("%+v: err=%v", invalid, err)
		}
	}

	person, err := f.app.FindUserByUsername(ctx, "alice")
	if err != nil || person.Kind != "person" || person.HomeDirectory != "/home/alice" || person.LoginShell != "/bin/bash" {
		t.Fatalf("person defaults: %+v err=%v", person, err)
	}
	service, err := f.app.CreateUser(ctx, application.CreateUser{Username: "u_backup", DisplayName: "Backups", Kind: "service"})
	if err != nil || service.HomeDirectory != "/nonexistent" || service.LoginShell != "/sbin/nologin" || service.UIDNumber != 20003 {
		t.Fatalf("service defaults: %+v err=%v", service, err)
	}

	// Retiring a user never frees its number.
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: person.ID, Status: ptr("retired"), ExpectedRevision: person.Revision}); err != nil {
		t.Fatal(err)
	}
	if _, got, err := create(application.CreateUser{Username: "oscar"}); err != nil || got != 20004 {
		t.Fatalf("after retirement: uid=%d err=%v", got, err)
	}

	first, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_first", DisplayName: "First"})
	if err != nil || first.GIDNumber != 10000 {
		t.Fatalf("first group: %+v err=%v", first, err)
	}
	legacy, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_legacy", DisplayName: "Legacy", GIDNumber: 3000})
	if err != nil || legacy.GIDNumber != 3000 {
		t.Fatalf("explicit gid: %+v err=%v", legacy, err)
	}
	if second, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_second", DisplayName: "Second"}); err != nil || second.GIDNumber != 10001 {
		t.Fatalf("second group: %+v err=%v", second, err)
	}

	if _, err := f.pool.Exec(ctx, `UPDATE users SET uid_number=30000 WHERE username='bob'`); err == nil || !strings.Contains(err.Error(), "cannot change") {
		t.Fatalf("a UID number changed: %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE users SET kind='service' WHERE username='bob'`); err == nil {
		t.Fatal("a user's kind changed")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE groups SET gid_number=30000 WHERE name='g_first'`); err == nil || !strings.Contains(err.Error(), "cannot change") {
		t.Fatalf("a GID number changed: %v", err)
	}
}

func TestUIDRangeExhaustionIsReported(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if err := f.app.SetPOSIXIDRange(application.POSIXIDRange{Minimum: 40000, Maximum: 40001}); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	f.user("bob")
	_, err := f.app.CreateUser(ctx, application.CreateUser{Username: "carol", DisplayName: "Carol", Email: "carol@example.test"})
	if !application.IsKind(err, application.KindConflict) || !strings.Contains(err.Error(), "no UID numbers are left in the range 40000–40001") {
		t.Fatalf("err=%v", err)
	}
	if err := f.app.SetPOSIXIDRange(application.POSIXIDRange{Minimum: 60000, Maximum: 70000}); err == nil {
		t.Fatal("accepted a range containing 65534")
	}
}

func TestEditUserAccountFields(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.user("alice")
	alice, err := f.app.FindUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	result, err := f.app.PatchUser(ctx, application.UserPatch{ID: alice.ID, Surname: ptr("Liddell"),
		LoginShell: ptr("/bin/zsh"), ExpectedRevision: alice.Revision})
	if err != nil || result.Revision == alice.Revision || result.Surname != "Liddell" || result.LoginShell != "/bin/zsh" ||
		result.HomeDirectory != "/home/alice" || result.UIDNumber != alice.UIDNumber {
		t.Fatalf("edit: %+v err=%v", result, err)
	}
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: alice.ID, HomeDirectory: ptr("relative"),
		ExpectedRevision: result.Revision}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("relative home directory: %v", err)
	}
}

func TestLDAPDesiredStateListsDirectoryAccounts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	breakGlass, err := f.app.FindUserByUsername(ctx, application.BreakGlassUsername)
	if err != nil || !breakGlass.IsBreakGlass() {
		t.Fatalf("break-glass account has a UID: %+v err=%v", breakGlass, err)
	}
	f.user("alice")
	bob := f.user("bob")
	team := f.group("g_team")
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: bob, GroupID: team}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: bob, Status: ptr("disabled"), ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	state, err := f.app.LDAPDesiredState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var users []string
	for _, user := range state.Users {
		users = append(users, user.Username+":"+user.Status)
	}
	if !slices.Equal(users, []string{"alice:active", "bob:disabled"}) {
		t.Fatalf("desired users = %v; the break-glass account must not be one", users)
	}
	// Everyone active has g_iam_user; a disabled user belongs to no group.
	// The built-in g_ldap_reader is there too, with no members yet.
	if len(state.Groups) != 3 || state.Groups[0].Name != "g_iam_user" || state.Groups[0].GIDNumber != 2000 ||
		!slices.Equal(state.Groups[0].Usernames, []string{"alice"}) ||
		state.Groups[1].Name != "g_ldap_reader" || state.Groups[1].GIDNumber != 2001 || len(state.Groups[1].Usernames) != 0 ||
		state.Groups[2].GIDNumber != 10000 || len(state.Groups[2].Usernames) != 0 {
		t.Fatalf("desired groups = %+v", state.Groups)
	}
}

func ptr[T any](value T) *T { return &value }

// After an older database is restored, the directory still holds the numbers
// given out since. The sync moves the counters past those inside the range.
func TestSyncRaisesTheCountersAboveTheDirectory(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	create := func(username string) int {
		t.Helper()
		user, err := f.app.CreateUser(ctx, application.CreateUser{Username: username, DisplayName: username, Email: username + "@example.test"})
		if err != nil {
			t.Fatal(err)
		}
		return user.UIDNumber
	}
	if uid := create("alice"); uid != 10000 {
		t.Fatalf("alice: %d", uid)
	}
	for _, c := range []struct {
		uids, gids []int
		raised     bool
	}{
		{[]int{10500, 10200}, []int{20}, true}, // 20 is outside the range
		{[]int{10100}, nil, false},             // lower than the counter
		{[]int{70000}, nil, false},             // outside the range
		// A number outside the range doesn't keep those inside from counting.
		{[]int{10600, 70000, 0}, nil, true},
	} {
		if _, _, raised, err := f.app.RaisePOSIXCounters(ctx, c.uids, c.gids); err != nil || raised != c.raised {
			t.Fatalf("raise to %v/%v: %v %v", c.uids, c.gids, raised, err)
		}
	}
	if uid := create("bob"); uid != 10601 {
		t.Fatalf("bob: %d", uid)
	}
}

// posix_defaults give new accounts their home and shell; existing accounts
// keep theirs, and a chosen value wins.
func TestPOSIXDefaultsApplyToNewAccounts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.user("ann")
	for _, bad := range []application.POSIXDefaults{
		{HomeBase: "home", Shell: "/bin/zsh", ServiceShell: "/usr/sbin/nologin"},
		{HomeBase: "/" + strings.Repeat("h", 224), Shell: "/bin/zsh", ServiceShell: "/usr/sbin/nologin"},
		{HomeBase: "/srv/home", Shell: "zsh", ServiceShell: "/usr/sbin/nologin"},
		{HomeBase: "/srv/home", Shell: "/bin/zsh", ServiceShell: ""},
	} {
		if err := f.app.SetPOSIXDefaults(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
	if err := f.app.SetPOSIXDefaults(application.POSIXDefaults{HomeBase: "/srv/home/", Shell: "/bin/zsh", ServiceShell: "/usr/sbin/nologin"}); err != nil {
		t.Fatal(err)
	}
	f.user("bob")
	_, err := f.app.CreateUser(ctx, application.CreateUser{Username: "su_bot", DisplayName: "Bot", Kind: application.UserKindService})
	mustAllow(t, "service account", err)
	_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "cat", DisplayName: "cat", Email: "cat@example.test",
		HomeDirectory: "/home/cat", LoginShell: "/bin/bash"})
	mustAllow(t, "chosen home and shell", err)
	for name, want := range map[string][2]string{"ann": {"/home/ann", "/bin/bash"}, "bob": {"/srv/home/bob", "/bin/zsh"},
		"su_bot": {"/nonexistent", "/usr/sbin/nologin"}, "cat": {"/home/cat", "/bin/bash"}} {
		user, err := f.app.FindUserByUsername(ctx, name)
		if err != nil || user.HomeDirectory != want[0] || user.LoginShell != want[1] {
			t.Errorf("%s: home=%q shell=%q err=%v, want %v", name, user.HomeDirectory, user.LoginShell, err, want)
		}
	}
}

// A service account's password is readable by its domain's owners, so only
// root owners give one a shell that logs in.
func TestOnlyRootOwnersGiveServiceAccountsAShell(t *testing.T) {
	f := setup(t)
	admin := as(bootstrapApprover(t, f))
	owner := as(f.user("ci_owner"))
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "ci", DisplayName: "CI", Owners: []string{"ci_owner"}})
	mustAllow(t, "domain", err)
	_, err = f.app.CreateUser(owner, application.CreateUser{Username: "su_shell", DisplayName: "Shell", Kind: application.UserKindService, Domain: "ci", LoginShell: "/bin/bash"})
	if !application.IsKind(err, application.KindForbidden) || !strings.Contains(err.Error(), "other than /sbin/nologin") {
		t.Fatalf("a domain owner gives a new service account a shell: %v", err)
	}
	bot, err := f.app.CreateUser(owner, application.CreateUser{Username: "su_bot", DisplayName: "Bot", Kind: application.UserKindService, Domain: "ci"})
	mustAllow(t, "a domain owner makes a service account", err)
	_, err = f.app.PatchUser(owner, application.UserPatch{ID: bot.ID, LoginShell: ptr("/bin/bash"), ExpectedRevision: bot.Revision})
	if !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("a domain owner gives a service account a shell: %v", err)
	}
	_, err = f.app.PatchUser(owner, application.UserPatch{ID: bot.ID, DisplayName: ptr("Build bot"), ExpectedRevision: bot.Revision})
	mustAllow(t, "a domain owner edits the rest", err)
	bot, err = f.app.FindUserByUsername(context.Background(), "su_bot")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.app.PatchUser(admin, application.UserPatch{ID: bot.ID, LoginShell: ptr("/bin/bash"), ExpectedRevision: bot.Revision})
	mustAllow(t, "a root owner gives it a shell", err)
}

// A new account can't take a system account's name, or one grant.yaml
// reserves; an account that already has one keeps it.
func TestReservedUsernames(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.user("postgres")
	f.app.SetReservedUsernames([]string{" Postgres "})
	for _, name := range []string{"root", "sshd", "postgres"} {
		_, err := f.app.CreateUser(ctx, application.CreateUser{Username: name, DisplayName: name, Email: name + "@example.test"})
		if !application.IsKind(err, application.KindValidation) || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.app.FindUserByUsername(ctx, "postgres"); err != nil {
		t.Fatal("the existing account went:", err)
	}
	f.user("rooted")
}
