package ldapreconcile

import (
	"context"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"grant/internal/testenv"

	ldap "github.com/go-ldap/ldap/v3"
)

// TestLDAPDirectoryIntegration runs the reconciler against a real directory
// inside its own ou=grant-integration subtree, which it creates and removes.
// It passes against the development OpenLDAP and against 389 DS 2.4 with the
// MemberOf plugin enabled.
func TestLDAPDirectoryIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-integration")

	bot := person("ldap_test_bot", 30002)
	bot.Kind, bot.HomeDirectory, bot.LoginShell = "service", "/nonexistent", "/sbin/nologin"
	alice := person("ldap_test_alice", 30001)
	alice.Email, alice.Surname = "alice@example.test", "Liddell"
	desired := DesiredState{
		Users: []DesiredUser{alice, bot},
		Groups: []DesiredGroup{
			primaryGroup(),
			{Name: "g_ldap_test_team", GIDNumber: 30010, Description: "Integration team", Usernames: []string{"ldap_test_alice", "ldap_test_bot"}},
		},
	}
	result, err := Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 2 || result.GroupsCreated != 2 {
		t.Fatalf("first run: result=%+v err=%v", result, err)
	}
	users := listedUsers(t, ctx, directory)
	if got := users["ldap_test_bot"]; !equalDN(got.DN, "uid=ldap_test_bot,"+config.ServiceAccountsBaseDN) ||
		!slices.Equal(got.Attributes["uidnumber"], []string{"30002"}) || !slices.Equal(got.Attributes["gidnumber"], []string{"2000"}) {
		t.Fatalf("service account = %+v", got)
	}
	result, err = Reconcile(ctx, config, desired, directory, true)
	if err != nil || len(result.Planned) != 0 || len(result.Errors) != 0 {
		t.Fatalf("a second run must find nothing to do: planned=%v errors=%v err=%v", result.Planned, result.Errors, err)
	}

	// memberOf is maintained by the directory server, as Authelia expects.
	snapshot, err := directory.readExplorer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var aliceMemberOf []string
	for _, user := range snapshot.Users {
		if user.Username == "ldap_test_alice" {
			aliceMemberOf = user.MemberOf
		}
	}
	wantMemberOf := []string{"cn=g_iam_user," + config.GroupsBaseDN, "cn=g_ldap_test_team," + config.GroupsBaseDN}
	if len(aliceMemberOf) != 2 || len(missingDNs(wantMemberOf, aliceMemberOf)) != 0 {
		t.Fatalf("memberOf = %v, want %v", aliceMemberOf, wantMemberOf)
	}

	if err := directory.SetPassword(ctx, "uid=ldap_test_alice,"+config.UsersBaseDN, "integration password"); err != nil {
		t.Fatalf("set password: %v", err)
	}
	asAlice := config
	asAlice.BindDN, asAlice.BindPassword = "uid=ldap_test_alice,"+config.UsersBaseDN, "integration password"
	if conn, err := Connect(ctx, asAlice); err != nil {
		t.Fatalf("bind with the new password: %v", err)
	} else {
		conn.Close()
	}
	// Retire the bot and change Alice: the bot leaves its groups and is
	// deleted; Alice's entry is corrected in place.
	desired.Users[0].DisplayName, desired.Users[0].LoginShell = "Alice L.", "/bin/zsh"
	desired.Users[1].Status = "retired"
	desired.Groups[1].Usernames = []string{"ldap_test_alice"}
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersUpdated != 1 || result.UsersDeleted != 1 || result.MembershipsRemoved != 2 {
		t.Fatalf("third run: result=%+v err=%v", result, err)
	}
	users = listedUsers(t, ctx, directory)
	if _, exists := users["ldap_test_bot"]; exists {
		t.Fatal("the retired service account still exists")
	}
	if got := users["ldap_test_alice"].Attributes; got["cn"][0] != "Alice L." || got["loginshell"][0] != "/bin/zsh" || got["sn"][0] != "Liddell" {
		t.Fatalf("alice = %+v", got)
	}
	team := listedGroups(t, ctx, directory)["g_ldap_test_team"]
	if len(team.Members) != 1 || !slices.Equal(team.Attributes["gidnumber"], []string{"30010"}) ||
		!slices.Equal(team.Attributes["description"], []string{"Integration team"}) {
		t.Fatalf("team = %+v", team)
	}

	// Entries somebody else puts below Grant's bases are deleted, whatever
	// they are called: a stray person, a group outside Grant's naming, and an
	// entry using the name of a Grant user that has no entry yet. Grant makes
	// its own entry for that user afterwards and never takes the other over.
	carol := person("ldap_test_carol", 30003)
	desired.Users = append(desired.Users, carol)
	strayAttributes := func(name, uid string) map[string][]string {
		return map[string][]string{"uid": {name}, "cn": {name}, "sn": {name}, "uidNumber": {uid}, "gidNumber": {"2000"},
			"homeDirectory": {"/home/" + name}, "userPassword": {"a password Grant must not inherit"}}
	}
	for name, uid := range map[string]string{"ldap_test_stray": "31000", "ldap_test_carol": "31001"} {
		if err := directory.AddEntry(ctx, "uid="+name+","+config.UsersBaseDN, config.UserObjectClasses, strayAttributes(name, uid)); err != nil {
			t.Fatalf("add %s by hand: %v", name, err)
		}
	}
	if err := directory.AddEntry(ctx, "cn=staff,"+config.GroupsBaseDN, config.GroupObjectClasses,
		map[string][]string{"cn": {"staff"}, "gidNumber": {"31010"}, "member": {"uid=ldap_test_stray," + config.UsersBaseDN}}); err != nil {
		t.Fatalf("add a group by hand: %v", err)
	}
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || result.UsersDeleted != 2 || result.GroupsDeleted != 1 || result.UsersCreated != 0 || result.UsersUpdated != 0 ||
		len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "an entry for ldap_test_carol that Grant didn't create") {
		t.Fatalf("fourth run: result=%+v err=%v", result, err)
	}
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.MembershipsAdded != 1 {
		t.Fatalf("fifth run: result=%+v err=%v", result, err)
	}
	// What is left is Grant's: two users and the sign-in timing entry.
	users = listedUsers(t, ctx, directory)
	if _, exists := users["ldap_test_stray"]; exists || len(users) != 3 || !isSignInTimingEntry(users[timingName]) ||
		!slices.Equal(users["ldap_test_carol"].Attributes["uidnumber"], []string{"30003"}) {
		t.Fatalf("users after cleaning up = %+v", users)
	}
	asCarol := config
	asCarol.BindDN, asCarol.BindPassword = "uid=ldap_test_carol,"+config.UsersBaseDN, "a password Grant must not inherit"
	if conn, err := Connect(ctx, asCarol); err == nil {
		conn.Close()
		t.Fatal("Grant's new entry accepts the password of the entry it replaced")
	}
	if groups := listedGroups(t, ctx, directory); len(groups) != 2 {
		t.Fatalf("groups after cleaning up = %+v", groups)
	}

	// A Grant that has never synced only looks, and what it then deletes with
	// a root owner's agreement is everything, its own former entries too,
	// the sign-in timing entry among them; its first sync makes a new one.
	inventory, err := ReadInventory(ctx, directory)
	if err != nil || len(inventory.Users) != 3 || len(inventory.Groups) != 2 {
		t.Fatalf("inventory=%+v err=%v", inventory, err)
	}
	cleared, err := Clear(ctx, directory, inventory)
	if err != nil || len(cleared.Errors) != 0 || cleared.UsersDeleted != 3 || cleared.GroupsDeleted != 2 {
		t.Fatalf("clear: result=%+v err=%v", cleared, err)
	}
	if inventory, err = ReadInventory(ctx, directory); err != nil || len(inventory.Entries()) != 0 {
		t.Fatalf("after clearing: inventory=%+v err=%v", inventory, err)
	}
}

// integrationSubtree connects to the test directory as its administrator and
// gives the test a fresh subtree, ou=<name> below the suffix, with people,
// system and groups bases of its own. The subtree is removed afterwards.
func integrationSubtree(t *testing.T, ctx context.Context, name string) (Config, *LDAPDirectory) {
	t.Helper()
	ldapURL := testenv.Require(t, "GRANT_TEST_LDAP_URL")
	usersBase := requiredTestEnvironment(t, "GRANT_TEST_LDAP_USERS_BASE_DN")
	suffix := usersBase[strings.Index(usersBase, ",")+1:]
	root := "ou=" + name + "," + suffix
	config := testConfig()
	config.URL = ldapURL
	config.BindDN = requiredTestEnvironment(t, "GRANT_TEST_LDAP_BIND_DN")
	config.BindPassword = requiredTestEnvironment(t, "GRANT_TEST_LDAP_BIND_PASSWORD")
	config.UsersBaseDN, config.ServiceAccountsBaseDN, config.GroupsBaseDN = "ou=people,"+root, "ou=system,"+root, "ou=groups,"+root
	config.UserFilter, config.GroupFilter = "(objectClass=person)", "(objectClass=groupOfNames)"
	config.PageSize, config.OperationTimeout = 100, 5*time.Second
	// Optional, for an ldaps:// server with a private CA such as the 389 DS
	// container in test/account-password.sh.
	config.CAFile = os.Getenv("GRANT_TEST_LDAP_CA_FILE")

	connection, err := Connect(ctx, config)
	if err != nil {
		t.Fatalf("connect to test LDAP: %v", err)
	}
	directory := connection.(*LDAPDirectory)
	removeSubtree(t, directory, root)
	t.Cleanup(func() {
		removeSubtree(t, directory, root)
		directory.Close()
	})
	for _, dn := range []string{root, config.UsersBaseDN, config.ServiceAccountsBaseDN, config.GroupsBaseDN} {
		ou := strings.TrimPrefix(strings.Split(dn, ",")[0], "ou=")
		if err := directory.AddEntry(ctx, dn, []string{"organizationalUnit"}, map[string][]string{"ou": {ou}}); err != nil {
			t.Fatalf("create %s: %v", dn, err)
		}
	}
	return config, directory
}

func listedUsers(t *testing.T, ctx context.Context, directory *LDAPDirectory) map[string]ObservedUser {
	t.Helper()
	users, err := directory.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ObservedUser{}
	for _, user := range users {
		out[user.Username] = user
	}
	return out
}

func listedGroups(t *testing.T, ctx context.Context, directory *LDAPDirectory) map[string]ObservedGroup {
	t.Helper()
	groups, err := directory.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ObservedGroup{}
	for _, group := range groups {
		out[group.Name] = group
	}
	return out
}

// removeSubtree deletes an LDAP subtree, deepest entries first.
func removeSubtree(t *testing.T, directory *LDAPDirectory, base string) {
	t.Helper()
	request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 10, false, "(objectClass=*)", []string{"dn"}, nil)
	result, err := directory.conn.Search(request)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return
	}
	if err != nil {
		t.Fatalf("list %s for cleanup: %v", base, err)
	}
	dns := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		dns = append(dns, entry.DN)
	}
	sort.Slice(dns, func(i, j int) bool { return strings.Count(dns[i], ",") > strings.Count(dns[j], ",") })
	for _, dn := range dns {
		if err := directory.conn.Del(ldap.NewDelRequest(dn, nil)); err != nil {
			t.Fatalf("delete %s during cleanup: %v", dn, err)
		}
	}
}

func requiredTestEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s must be set when GRANT_TEST_LDAP_URL is set", name)
	}
	return value
}

// An agreement to take a directory over names its base entries by ID, so a
// base deleted and made again is another directory.
func TestDirectoryIdentityFollowsTheBaseEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-identity")
	first, err := directoryIdentity(ctx, directory, config)
	if err != nil || strings.Contains(first, "()") || strings.Contains(first, "missing") {
		t.Fatalf("identity=%q err=%v", first, err)
	}
	if err := directory.DeleteEntry(ctx, config.GroupsBaseDN); err != nil {
		t.Fatal(err)
	}
	if gone, err := directoryIdentity(ctx, directory, config); err != nil || !strings.Contains(gone, config.GroupsBaseDN+" (missing)") {
		t.Fatalf("identity without the groups base=%q err=%v", gone, err)
	}
	if err := directory.AddEntry(ctx, config.GroupsBaseDN, []string{"organizationalUnit"}, map[string][]string{"ou": {"groups"}}); err != nil {
		t.Fatal(err)
	}
	if again, err := directoryIdentity(ctx, directory, config); err != nil || again == first {
		t.Fatalf("a remade base kept the identity %q: %v", again, err)
	}
}

// On OpenLDAP Grant locks a disabled person with ppolicy's permanent lock,
// lifts that lock when the person is active again, and leaves a lock
// ppolicy set itself alone.
func TestPPolicyAccountLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-ppolicy")
	suffix := config.UsersBaseDN[strings.Index(config.UsersBaseDN, ",ou=grant-ppolicy,")+len(",ou=grant-ppolicy,"):]
	policies, err := directory.conn.Search(ldap.NewSearchRequest(suffix, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 10, false,
		"(objectClass=pwdPolicy)", []string{"dn"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || policies == nil || len(policies.Entries) == 0 {
		if os.Getenv("GRANT_REQUIRE_INTEGRATION") == "1" {
			t.Fatalf("the test directory has no password policy, which test/fixtures/openldap provides: %v", err)
		}
		t.Skipf("the test directory has no password policy (test/fixtures/openldap has one): %v", err)
	}
	config.AccountLockAttribute = "pwdAccountLockedTime"
	directory.config = config

	desired := DesiredState{Users: []DesiredUser{person("ldap_test_alice", 30001)}, Groups: []DesiredGroup{primaryGroup()}}
	dn := "uid=ldap_test_alice," + config.UsersBaseDN
	reconcile := func(step string) Result {
		t.Helper()
		result, err := Reconcile(ctx, config, desired, directory, false)
		if err != nil || len(result.Errors) != 0 {
			t.Fatalf("%s: result=%+v err=%v", step, result, err)
		}
		return result
	}
	lock := func() []string {
		return listedUsers(t, ctx, directory)["ldap_test_alice"].Attributes["pwdaccountlockedtime"]
	}
	binds := func() bool {
		asAlice := config
		asAlice.BindDN, asAlice.BindPassword = dn, "integration password"
		conn, err := Connect(ctx, asAlice)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}

	reconcile("create")
	if err := directory.SetPassword(ctx, dn, "integration password"); err != nil {
		t.Fatalf("set password: %v", err)
	}
	if got := lock(); len(got) != 0 || !binds() {
		t.Fatalf("an active person: lock=%v, binds=%v", got, binds())
	}
	desired.Users[0].Status = "disabled"
	reconcile("disable")
	if got := lock(); !slices.Equal(got, []string{permanentLock}) || binds() {
		t.Fatalf("a disabled person: lock=%v, binds=%v", got, binds())
	}
	desired.Users[0].Status = "active"
	reconcile("reactivate")
	if got := lock(); len(got) != 0 || !binds() {
		t.Fatalf("a reactivated person: lock=%v, binds=%v", got, binds())
	}

	stamp := time.Now().UTC().Format("20060102150405Z")
	if err := directory.ModifyEntry(ctx, dn, nil, map[string][]string{"pwdAccountLockedTime": {stamp}}); err != nil {
		t.Fatalf("lock as ppolicy does: %v", err)
	}
	if result := reconcile("ppolicy's lock"); result.UsersUpdated != 0 {
		t.Fatalf("sync changed a person ppolicy locked: %+v", result)
	}
	if got := lock(); !slices.Equal(got, []string{stamp}) || binds() {
		t.Fatalf("ppolicy's lock: lock=%v, binds=%v", got, binds())
	}
}

// The test directory loads rfc2307bis, so Grant's classes fit it; a class
// list that can't hold mail is refused before anything is written.
func TestSchemaCheckReadsTheDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, directory := integrationSubtree(t, ctx, "grant-schema")
	if err := directory.CheckSchema(ctx); err != nil {
		t.Fatal(err)
	}
	directory.config.UserObjectClasses = []string{"top", "person", "posixAccount"}
	if err := directory.CheckSchema(ctx); err == nil || !strings.Contains(err.Error(), "doesn't allow mail") {
		t.Fatalf("a class list without mail: %v", err)
	}
}
