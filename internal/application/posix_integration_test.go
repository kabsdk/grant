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
