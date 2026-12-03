package ldapreconcile

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"grant/internal/application"
)

// fakeDirectory keeps entries in memory and records every write. users is
// keyed by lower-case username and groups by name; a test may use any other
// key for an entry that has no such name.
type fakeDirectory struct {
	users   map[string]ObservedUser
	groups  map[string]ObservedGroup
	failAdd map[string]bool
	// failModify refuses a change that replaces this attribute.
	failModify string
	calls      []string
	// passwords maps a lower-case DN to its password.
	passwords map[string]string
}

func newFakeDirectory() *fakeDirectory {
	return &fakeDirectory{users: map[string]ObservedUser{}, groups: map[string]ObservedGroup{}, failAdd: map[string]bool{},
		passwords: map[string]string{}}
}

func (d *fakeDirectory) SetPassword(_ context.Context, dn, password string) error {
	d.calls = append(d.calls, "set password "+dn)
	d.passwords[normalizeDN(dn)] = password
	return nil
}

func (d *fakeDirectory) HasPassword(_ context.Context, dn, password string) (bool, error) {
	d.calls = append(d.calls, "check password "+dn)
	return d.passwords[normalizeDN(dn)] == password, nil
}

func (d *fakeDirectory) ListUsers(context.Context) ([]ObservedUser, error) {
	out := make([]ObservedUser, 0, len(d.users))
	for _, user := range d.users {
		out = append(out, user)
	}
	return out, nil
}
func (d *fakeDirectory) ReadUser(_ context.Context, dn string) (ObservedUser, bool, error) {
	for _, user := range d.users {
		if equalDN(user.DN, dn) {
			return user, true, nil
		}
	}
	return ObservedUser{}, false, nil
}
func (d *fakeDirectory) ListGroups(context.Context) ([]ObservedGroup, error) {
	out := make([]ObservedGroup, 0, len(d.groups))
	for _, group := range d.groups {
		group.Members = append([]string(nil), group.Members...)
		out = append(out, group)
	}
	return out, nil
}
func (d *fakeDirectory) AddEntry(_ context.Context, dn string, classes []string, attributes map[string][]string) error {
	d.calls = append(d.calls, "add "+dn)
	if d.failAdd[dn] {
		return fmt.Errorf("refused")
	}
	if uid := attributes["uid"]; len(uid) == 1 {
		d.users[strings.ToLower(uid[0])] = ObservedUser{DN: dn, Username: uid[0], ObjectClasses: classes, Attributes: copyAttributes(attributes)}
		return nil
	}
	name := attributes["cn"][0]
	d.groups[name] = ObservedGroup{DN: dn, Name: name, Members: attributes["member"], ObjectClasses: classes, Attributes: copyAttributes(attributes)}
	return nil
}
func (d *fakeDirectory) ModifyEntry(_ context.Context, dn string, addClasses []string, replace map[string][]string) error {
	d.calls = append(d.calls, "modify "+dn+" "+strings.Join(sortedKeys(replace), ","))
	if _, refused := replace[d.failModify]; refused {
		return fmt.Errorf("refused")
	}
	for key, user := range d.users {
		if equalDN(user.DN, dn) {
			user.ObjectClasses = append(user.ObjectClasses, addClasses...)
			for name, values := range replace {
				user.Attributes[name] = values
			}
			d.users[key] = user
			return nil
		}
	}
	for name, group := range d.groups {
		if equalDN(group.DN, dn) {
			group.ObjectClasses = append(group.ObjectClasses, addClasses...)
			for attribute, values := range replace {
				group.Attributes[attribute] = values
			}
			d.groups[name] = group
			return nil
		}
	}
	return fmt.Errorf("no entry %s", dn)
}
func (d *fakeDirectory) DeleteEntry(_ context.Context, dn string) error {
	d.calls = append(d.calls, "delete "+dn)
	for key, user := range d.users {
		if equalDN(user.DN, dn) {
			delete(d.users, key)
			return nil
		}
	}
	for name, group := range d.groups {
		if equalDN(group.DN, dn) {
			delete(d.groups, name)
			return nil
		}
	}
	return fmt.Errorf("no entry %s", dn)
}
func (d *fakeDirectory) AddMembers(_ context.Context, group ObservedGroup, members []string) error {
	d.calls = append(d.calls, "add members to "+group.Name)
	current := d.groups[group.Name]
	current.Members = append(current.Members, members...)
	d.groups[group.Name] = current
	return nil
}
func (d *fakeDirectory) RemoveMembers(_ context.Context, group ObservedGroup, members []string) error {
	d.calls = append(d.calls, "remove members from "+group.Name)
	current := d.groups[group.Name]
	var retained []string
	for _, existing := range current.Members {
		remove := false
		for _, member := range members {
			remove = remove || equalDN(existing, member)
		}
		if !remove {
			retained = append(retained, existing)
		}
	}
	current.Members = retained
	d.groups[group.Name] = current
	return nil
}
func (d *fakeDirectory) Close() {}

const primaryGID = 2000

func testConfig() Config {
	return Config{
		MaxRemovalsPerRun: testRemovalLimit,
		UsersBaseDN:       "ou=people,dc=example", ServiceAccountsBaseDN: "ou=system,dc=example", GroupsBaseDN: "ou=groups,dc=example",
		UsernameAttribute: "uid", GroupNameAttribute: "cn", GroupMemberAttribute: "member",
		UserObjectClasses:  []string{"top", "inetOrgPerson", "posixAccount", "shadowAccount"},
		GroupObjectClasses: []string{"top", "groupOfNames", "posixGroup"},
	}
}

// testRemovalLimit is high enough that the removal limit never interferes
// with tests about other behaviour.
const testRemovalLimit = 1000

func person(name string, uid int) DesiredUser {
	return DesiredUser{Username: name, Kind: "person", DisplayName: strings.ToUpper(name[:1]) + name[1:], Status: "active",
		UIDNumber: uid, HomeDirectory: "/home/" + name, LoginShell: "/bin/bash"}
}

func userDN(name string) string { return "uid=" + name + ",ou=people,dc=example" }

// observedPerson is an LDAP entry that already matches person(name, uid).
func observedPerson(name string, uid int) ObservedUser {
	want := testConfig().userAttributes(person(name, uid), primaryGID)
	return ObservedUser{DN: userDN(name), Username: name, ObjectClasses: []string{"top", "inetOrgPerson", "posixAccount", "shadowAccount"},
		Attributes: copyAttributes(want)}
}

func observedGroup(name string, gid int, members ...string) ObservedGroup {
	return ObservedGroup{DN: "cn=" + name + ",ou=groups,dc=example", Name: name, Members: members,
		ObjectClasses: []string{"top", "groupOfNames", "posixGroup"}, Attributes: map[string][]string{"gidnumber": {strconv.Itoa(gid)}}}
}

func primaryGroup() DesiredGroup {
	return DesiredGroup{Name: "g_iam_user", GIDNumber: primaryGID}
}

func TestReconcileAddsCorrectsAndRemoves(t *testing.T) {
	desired := DesiredState{
		Users: []DesiredUser{person("alice", 10001), person("bob", 10002)},
		Groups: []DesiredGroup{
			primaryGroup(),
			{Name: "g_empty", GIDNumber: 10010},
			{Name: "g_new", GIDNumber: 10011, Usernames: []string{"alice"}},
			{Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice", "bob"}},
		},
	}
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users["bob"] = observedPerson("bob", 10002)
	// The directory spells DNs its own way; they are still Grant's entries.
	directory.users["bob"] = ObservedUser{DN: "UID=BOB,OU=people,DC=example", Username: "bob",
		ObjectClasses: directory.users["bob"].ObjectClasses, Attributes: directory.users["bob"].Attributes}
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), "UID=BOB,OU=people,DC=example")
	directory.groups["g_team"] = observedGroup("g_team", 10012, "UID=alice,OU=people,DC=example", userDN("former"))
	directory.groups["g_extra"] = observedGroup("g_extra", 10013, userDN("former"))

	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if result.GroupsCreated != 1 || result.GroupsDeleted != 1 || result.MembershipsAdded != 2 || result.MembershipsRemoved != 1 ||
		result.UsersUpdated != 0 || result.UsersDeleted != 0 || result.GroupsUpdated != 0 {
		t.Fatalf("counts: %+v", result)
	}
	if got := directory.groups["g_new"].Attributes["gidnumber"]; !slices.Equal(got, []string{"10011"}) {
		t.Fatalf("created group gidNumber = %v", got)
	}
	if _, exists := directory.groups["g_extra"]; exists {
		t.Fatal("a group absent from Grant was kept")
	}
	members := append([]string(nil), directory.groups["g_team"].Members...)
	sort.Strings(members)
	wantMembers := []string{userDN("alice"), userDN("bob")}
	if len(members) != 2 || len(missingDNs(wantMembers, members)) != 0 || len(missingDNs(members, wantMembers)) != 0 {
		t.Fatalf("members: %v", members)
	}
	if _, exists := directory.groups["g_empty"]; exists {
		t.Fatal("empty Grant group was materialized as groupOfNames")
	}
}

func TestUsersAreCreatedAndCorrected(t *testing.T) {
	carol := person("carol", 10003)
	carol.Kind, carol.HomeDirectory, carol.LoginShell = "service", "/nonexistent", "/sbin/nologin"
	dave := person("dave", 10004)
	dave.Status = "disabled"
	alice := person("alice", 10001)
	alice.Email, alice.Surname = "alice@example.test", "Liddell"
	desired := DesiredState{
		Users:  []DesiredUser{alice, carol, dave},
		Groups: []DesiredGroup{primaryGroup(), {Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice"}}},
	}
	directory := newFakeDirectory()
	stale := observedPerson("alice", 10001)
	stale.ObjectClasses = []string{"top", "inetOrgPerson"}
	stale.Attributes["cn"] = []string{"Old name"}
	delete(stale.Attributes, "loginshell")
	directory.users["alice"] = stale
	directory.users["dave"] = observedPerson("dave", 10004)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), userDN("dave"))
	directory.groups["g_team"] = observedGroup("g_team", 10012, userDN("dave"))

	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.UsersUpdated != 1 || result.UsersDeleted != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	created := directory.users["carol"]
	if created.DN != "uid=carol,ou=system,dc=example" || !slices.Equal(created.Attributes["uidnumber"], []string{"10003"}) ||
		!slices.Equal(created.Attributes["gidnumber"], []string{"2000"}) || !slices.Equal(created.Attributes["sn"], []string{"carol"}) ||
		!slices.Equal(created.Attributes["loginshell"], []string{"/sbin/nologin"}) {
		t.Fatalf("created service account = %+v", created)
	}
	updated := directory.users["alice"]
	if updated.Attributes["cn"][0] != "Alice" || updated.Attributes["sn"][0] != "Liddell" || updated.Attributes["mail"][0] != "alice@example.test" ||
		updated.Attributes["loginshell"][0] != "/bin/bash" || !slices.Contains(updated.ObjectClasses, "posixAccount") {
		t.Fatalf("updated user = %+v", updated)
	}
	if _, kept := directory.users["dave"]; !kept {
		t.Fatal("a disabled user's entry was deleted")
	}
	primary := directory.groups["g_iam_user"].Members
	if len(primary) != 2 || len(missingDNs([]string{userDN("alice"), "uid=carol,ou=system,dc=example"}, primary)) != 0 {
		t.Fatalf("primary group members = %v, want every active user and no disabled one", primary)
	}
	if team := directory.groups["g_team"].Members; len(team) != 1 || !equalDN(team[0], userDN("alice")) {
		t.Fatalf("g_team members = %v", team)
	}
}

// An entry with Grant's name but another number is not the entry Grant made.
// Grant never takes it over or renumbers it: it deletes it, and makes its own
// at the next run.
func TestEntriesWithOtherNumbersAreReplaced(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 5000)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
	directory.groups["g_team"] = observedGroup("g_team", 7000, userDN("alice"))
	desired := DesiredState{
		Users:  []DesiredUser{person("alice", 10001)},
		Groups: []DesiredGroup{primaryGroup(), {Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice"}}},
	}
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || result.UsersDeleted != 1 || result.GroupsDeleted != 1 || result.UsersCreated != 0 || result.GroupsCreated != 0 || result.UsersUpdated != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	problems := strings.Join(result.Errors, "\n")
	if len(result.Errors) != 2 || !strings.Contains(problems, "an entry for alice that Grant didn't create") ||
		!strings.Contains(problems, "an entry for g_team that Grant didn't create") {
		t.Fatalf("errors=%v", result.Errors)
	}
	for _, call := range directory.calls {
		if strings.HasPrefix(call, "modify ") {
			t.Fatalf("an entry Grant didn't create was changed: %v", directory.calls)
		}
	}

	result, err = Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.GroupsCreated != 1 {
		t.Fatalf("second run: result=%+v err=%v", result, err)
	}
	if directory.users["alice"].Attributes["uidnumber"][0] != "10001" || directory.groups["g_team"].Attributes["gidnumber"][0] != "10012" {
		t.Fatal("Grant's own entries lack Grant's numbers")
	}
}

func TestRetiredUserIsDeletedAfterLeavingGroups(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users["bob"] = observedPerson("bob", 10002)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), userDN("bob"))
	bob := person("bob", 10002)
	bob.Status = "retired"
	desired := DesiredState{Users: []DesiredUser{person("alice", 10001), bob}, Groups: []DesiredGroup{primaryGroup()}}

	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersDeleted != 1 || result.MembershipsRemoved != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	removed := slices.Index(directory.calls, "remove members from g_iam_user")
	deleted := slices.Index(directory.calls, "delete "+userDN("bob"))
	if removed < 0 || deleted < removed {
		t.Fatalf("the user must leave its groups before its entry is deleted: %v", directory.calls)
	}
}

func TestEmptyGroupsAreKeptWhereTheDirectoryAllowsThem(t *testing.T) {
	newDirectory := func() *fakeDirectory {
		directory := newFakeDirectory()
		directory.users["alice"] = observedPerson("alice", 10001)
		directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
		directory.groups["g_left"] = observedGroup("g_left", 10012, userDN("alice"))
		return directory
	}
	desired := aliceOnly(DesiredGroup{Name: "g_left", GIDNumber: 10012}, DesiredGroup{Name: "g_unused", GIDNumber: 10013})
	config := testConfig()
	config.AllowEmptyGroups = true
	directory := newDirectory()
	result, err := Reconcile(context.Background(), config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.GroupsCreated != 1 || result.GroupsDeleted != 0 || result.MembershipsRemoved != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if left := directory.groups["g_left"]; len(left.Members) != 0 {
		t.Fatalf("g_left members = %v", left.Members)
	}
	if unused, exists := directory.groups["g_unused"]; !exists || len(unused.Members) != 0 || unused.Attributes["gidnumber"][0] != "10013" {
		t.Fatalf("g_unused = %+v", unused)
	}

	directory = newDirectory()
	result, err = Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || result.GroupsDeleted != 1 || result.GroupsCreated != 0 {
		t.Fatalf("without empty groups: result=%+v err=%v", result, err)
	}
}

// Grant owns the user and group entries below its bases: whatever it doesn't
// know there is deleted, whatever it is called.
func TestUnknownUsersAndGroupsAreDeleted(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users["stranger"] = observedPerson("stranger", 12345)
	// A second entry claiming alice's name elsewhere, and one with no single
	// username: neither is Grant's.
	directory.users["alice-copy"] = ObservedUser{DN: "uid=alice,ou=team,ou=people,dc=example", Username: "alice",
		Attributes: map[string][]string{"uidnumber": {"10001"}}}
	directory.users["nameless"] = ObservedUser{DN: "cn=odd,ou=people,dc=example"}
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), userDN("stranger"))
	directory.groups["staff"] = observedGroup("staff", 500, userDN("alice"))
	desired := DesiredState{Users: []DesiredUser{person("alice", 10001)}, Groups: []DesiredGroup{primaryGroup()}}

	plan, err := Reconcile(context.Background(), testConfig(), desired, directory, true)
	if err != nil || len(directory.calls) != 0 {
		t.Fatalf("dry run: calls=%v err=%v", directory.calls, err)
	}
	planned := strings.Join(plan.Planned, "\n")
	for _, want := range []string{"delete unknown user stranger at " + userDN("stranger"), "delete unknown group staff",
		"delete unknown user at cn=odd,ou=people,dc=example", "delete unknown user alice at uid=alice,ou=team,ou=people,dc=example"} {
		if !strings.Contains(planned, want) {
			t.Fatalf("plan lacks %q:\n%s", want, planned)
		}
	}

	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || result.UsersDeleted != 3 || result.GroupsDeleted != 1 || result.MembershipsRemoved != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	// Only Grant's own entries are left: alice's and the sign-in timing entry.
	if _, kept := directory.users[application.SignInTimingUsername]; !kept || len(directory.users) != 2 || len(directory.groups) != 1 {
		t.Fatalf("left in the directory: users=%v groups=%v", directory.users, directory.groups)
	}
	if _, kept := directory.users["alice"]; !kept || directory.users["alice"].DN != userDN("alice") {
		t.Fatal("Grant's own entry for alice was deleted")
	}
	// alice keeps her own entry, so nothing waits for the copy to go.
	if len(result.Errors) != 0 {
		t.Fatalf("errors=%v", result.Errors)
	}
}

func TestMissingPrimaryGroupBlocksUserChanges(t *testing.T) {
	directory := newFakeDirectory()
	desired := DesiredState{Users: []DesiredUser{person("alice", 10001)}}
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || result.UsersCreated != 0 || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "primary group g_iam_user") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestFailedUserCreationIsNotAddedToGroups(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
	directory.groups["g_team"] = observedGroup("g_team", 10012, userDN("alice"), userDN("former"))
	directory.failAdd[userDN("carol")] = true
	desired := DesiredState{
		Users:  []DesiredUser{person("alice", 10001), person("carol", 10003)},
		Groups: []DesiredGroup{primaryGroup(), {Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice", "carol"}}},
	}
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "create user carol") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if len(directory.groups["g_team"].Members) != 2 || result.MembershipsRemoved != 0 {
		t.Fatalf("g_team = %v; a failed creation must add nothing and remove nothing", directory.groups["g_team"].Members)
	}
}

// A value the directory refuses for one attribute must not keep a disabled
// account unlocked.
func TestAccountLockIsWrittenOnItsOwn(t *testing.T) {
	config := testConfig()
	config.AccountLockAttribute = "nsAccountLock"
	directory := newFakeDirectory()
	directory.users["dave"] = observedPerson("dave", 10004)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID)
	directory.failModify = "mail"
	dave := person("dave", 10004)
	dave.Status, dave.Email = "disabled", "dåve@example.test"
	desired := DesiredState{Users: []DesiredUser{dave}, Groups: []DesiredGroup{primaryGroup()}}
	config.AllowEmptyGroups = true

	result, err := Reconcile(context.Background(), config, desired, directory, false)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "update user dave") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := directory.users["dave"].Attributes["nsaccountlock"]; !slices.Equal(got, []string{"true"}) {
		t.Fatalf("the account was not locked: nsAccountLock=%v calls=%v", got, directory.calls)
	}
	if !slices.Contains(directory.calls, "modify "+userDN("dave")+" nsaccountlock") {
		t.Fatalf("the lock did not go in its own request: %v", directory.calls)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	directory := newFakeDirectory()
	directory.groups["g_old"] = observedGroup("g_old", 10020, userDN("former"))
	desired := DesiredState{
		Users:  []DesiredUser{person("alice", 10001)},
		Groups: []DesiredGroup{primaryGroup(), {Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice"}}},
	}
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, true)
	if err != nil || len(directory.calls) != 0 {
		t.Fatalf("dry run wrote to LDAP: %v err=%v", directory.calls, err)
	}
	plan := strings.Join(result.Planned, "\n")
	for _, want := range []string{"create user alice at uid=alice,ou=people,dc=example with uidNumber 10001",
		"create group g_iam_user with gidNumber 2000 and 1 members", "create group g_team with gidNumber 10012", "delete unknown group g_old"} {
		if !strings.Contains(plan, want) {
			t.Fatalf("plan lacks %q:\n%s", want, plan)
		}
	}
}

func unknownGroups(count int) map[string]ObservedGroup {
	groups := map[string]ObservedGroup{"g_iam_user": observedGroup("g_iam_user", primaryGID, userDN("alice"))}
	for index := range count {
		name := fmt.Sprintf("g_old_%02d", index)
		groups[name] = observedGroup(name, 10100+index, userDN("alice"))
	}
	return groups
}

func aliceOnly(groups ...DesiredGroup) DesiredState {
	return DesiredState{Users: []DesiredUser{person("alice", 10001)}, Groups: append([]DesiredGroup{primaryGroup()}, groups...)}
}

func TestRemovalsOverTheLimitAreSkipped(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.groups = unknownGroups(12)
	// Grant suddenly wants only one new group: the classic "wrong or empty
	// database" symptom. Twelve deletions exceed the limit of ten.
	config := testConfig()
	config.MaxRemovalsPerRun = 10
	result, err := Reconcile(context.Background(), config, aliceOnly(DesiredGroup{Name: "g_new", GIDNumber: 10011, Usernames: []string{"alice"}}), directory, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.GroupsDeleted != 0 || len(directory.groups) != 14 {
		t.Fatalf("deleted %d groups over the limit; %d remain", result.GroupsDeleted, len(directory.groups))
	}
	if result.GroupsCreated != 1 {
		t.Fatalf("additions must still be applied: created=%d", result.GroupsCreated)
	}
	if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "skipped all 12 planned removals because the limit is 10") {
		t.Fatalf("errors=%v", result.Errors)
	}
}

func TestRemovalsWithinTheLimitAreApplied(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.groups = unknownGroups(10)
	config := testConfig()
	config.MaxRemovalsPerRun = 10
	result, err := Reconcile(context.Background(), config, aliceOnly(), directory, false)
	if err != nil || result.GroupsDeleted != 10 || len(result.Errors) != 0 {
		t.Fatalf("deleted=%d errors=%v err=%v", result.GroupsDeleted, result.Errors, err)
	}
}

// Deleting one group takes its access from every member, so it counts as
// that many removals: an empty Grant cannot quietly delete a few big groups.
func TestADeletedGroupCountsByItsMembers(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
	var members []string
	for index := range 11 {
		members = append(members, userDN(fmt.Sprintf("member%02d", index)))
	}
	directory.groups["g_big"] = observedGroup("g_big", 10100, members...)
	directory.groups["g_none"] = observedGroup("g_none", 10101)
	config := testConfig()
	config.MaxRemovalsPerRun = 11
	result, err := Reconcile(context.Background(), config, aliceOnly(), directory, false)
	if err != nil || result.GroupsDeleted != 0 || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "skipped all 12 planned removals") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	config.MaxRemovalsPerRun = 12
	result, err = Reconcile(context.Background(), config, aliceOnly(), directory, false)
	if err != nil || result.GroupsDeleted != 2 || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestRemovalLimitCountsMembershipsUsersAndZeroMeansNone(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users["bob"] = observedPerson("bob", 10002)
	directory.users["stranger"] = observedPerson("stranger", 12345)
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
	directory.groups["g_team"] = observedGroup("g_team", 10012, userDN("alice"), userDN("carol"), userDN("dan"))
	bob := person("bob", 10002)
	bob.Status = "retired"
	desired := aliceOnly(DesiredGroup{Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice"}})
	desired.Users = append(desired.Users, bob)
	config := testConfig()
	config.MaxRemovalsPerRun = 0
	result, err := Reconcile(context.Background(), config, desired, directory, false)
	if err != nil || result.MembershipsRemoved != 0 || result.UsersDeleted != 0 || len(directory.groups["g_team"].Members) != 3 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	config.MaxRemovalsPerRun = 3
	result, err = Reconcile(context.Background(), config, desired, directory, false)
	if err != nil || result.UsersDeleted != 0 || !strings.Contains(strings.Join(result.Errors, "\n"), "skipped all 4 planned removals") {
		t.Fatalf("an unknown user must count as a removal: result=%+v err=%v", result, err)
	}
	config.MaxRemovalsPerRun = 4
	result, err = Reconcile(context.Background(), config, desired, directory, false)
	if err != nil || result.MembershipsRemoved != 2 || result.UsersDeleted != 2 || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestInventoryAndClear(t *testing.T) {
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users["nameless"] = ObservedUser{DN: "cn=odd,ou=people,dc=example"}
	directory.groups["g_team"] = observedGroup("g_team", 10012, userDN("alice"))
	directory.groups["staff"] = observedGroup("staff", 500)

	inventory, err := ReadInventory(context.Background(), directory)
	if err != nil || len(inventory.Users) != 2 || len(inventory.Groups) != 2 || len(directory.calls) != 0 {
		t.Fatalf("inventory=%+v calls=%v err=%v", inventory, directory.calls, err)
	}
	want := []string{"cn=odd,ou=people,dc=example", userDN("alice"), "cn=g_team,ou=groups,dc=example", "cn=staff,ou=groups,dc=example"}
	if got := inventory.Entries(); !slices.Equal(got, want) {
		t.Fatalf("entries = %q, want users then groups: %q", got, want)
	}

	result, err := Clear(context.Background(), directory, inventory)
	if err != nil || result.UsersDeleted != 2 || result.GroupsDeleted != 2 || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if len(directory.users) != 0 || len(directory.groups) != 0 {
		t.Fatalf("left: users=%v groups=%v", directory.users, directory.groups)
	}
	if first := directory.calls[0]; !strings.HasPrefix(first, "delete cn=") || !strings.Contains(first, "ou=groups") {
		t.Fatalf("groups go first, so no group ever lists a deleted user: %v", directory.calls)
	}

	// An entry that is already gone is reported, not hidden.
	result, err = Clear(context.Background(), directory, inventory)
	if err != nil || len(result.Errors) != 4 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestNormalizeDNMatchesEqualDN(t *testing.T) {
	if normalizeDN("UID=Bob, OU=People,DC=example") != normalizeDN("uid=bob,ou=people,dc=example") {
		t.Fatal("equal DNs normalize differently")
	}
}
