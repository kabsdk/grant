package ldapreconcile

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"grant/internal/testenv"
)

// TestKeptPasswordsInARealDirectory checks against a real server that a new
// service account can sign in with the password Grant keeps, that the same
// password comes back when the entry is created again, and that a password
// already set is only confirmed. It works in its own ou=grant-password-integration
// subtree, which it creates and removes.
func TestKeptPasswordsInARealDirectory(t *testing.T) {
	ldapURL := testenv.Require(t, "GRANT_TEST_LDAP_URL")
	usersBase := requiredTestEnvironment(t, "GRANT_TEST_LDAP_USERS_BASE_DN")
	root := "ou=grant-password-integration," + usersBase[strings.Index(usersBase, ",")+1:]
	config := testConfig()
	config.URL = ldapURL
	config.BindDN = requiredTestEnvironment(t, "GRANT_TEST_LDAP_BIND_DN")
	config.BindPassword = requiredTestEnvironment(t, "GRANT_TEST_LDAP_BIND_PASSWORD")
	config.UsersBaseDN, config.ServiceAccountsBaseDN, config.GroupsBaseDN = "ou=people,"+root, "ou=system,"+root, "ou=groups,"+root
	config.UserFilter, config.GroupFilter = "(objectClass=person)", "(objectClass=groupOfNames)"
	config.PageSize, config.OperationTimeout = 100, 5*time.Second
	config.CAFile = os.Getenv("GRANT_TEST_LDAP_CA_FILE")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := Connect(ctx, config)
	if err != nil {
		t.Fatalf("connect to test LDAP: %v", err)
	}
	directory := connection.(*LDAPDirectory)
	removeSubtree(t, directory, root)
	defer func() {
		removeSubtree(t, directory, root)
		directory.Close()
	}()
	for _, dn := range []string{root, config.UsersBaseDN, config.ServiceAccountsBaseDN, config.GroupsBaseDN} {
		ou := strings.TrimPrefix(strings.Split(dn, ",")[0], "ou=")
		if err := directory.AddEntry(ctx, dn, []string{"organizationalUnit"}, map[string][]string{"ou": {ou}}); err != nil {
			t.Fatalf("create %s: %v", dn, err)
		}
	}

	account := DesiredUser{Username: "su_password_test", Kind: "service", DisplayName: "Password test", Status: "active", UIDNumber: 30101,
		HomeDirectory: "/nonexistent", LoginShell: "/sbin/nologin", KeptPassword: true, PasswordUnwritten: true}
	dn := "uid=su_password_test," + config.ServiceAccountsBaseDN
	directoryForCalls := newFakeDirectory()
	passwords := &fakePasswords{directory: directoryForCalls, kept: map[string]ServicePassword{
		"su_password_test": {ID: "row-1", Password: "first-kept-password-0123456789abcdefghijk"}}}
	desired := DesiredState{Users: []DesiredUser{account}, Groups: []DesiredGroup{primaryGroup()}, Passwords: passwords}
	canBind := func(password string) bool {
		t.Helper()
		has, err := directory.HasPassword(ctx, dn, password)
		if err != nil {
			t.Fatalf("check the password: %v", err)
		}
		return has
	}

	result, err := Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.PasswordsWritten != 1 {
		t.Fatalf("first run: result=%+v err=%v", result, err)
	}
	if !canBind("first-kept-password-0123456789abcdefghijk") || canBind("a wrong password") {
		t.Fatal("the new service account can't sign in with its kept password")
	}

	// A run that finds the password already set only confirms it.
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.PasswordsWritten != 0 || len(passwords.written) != 2 {
		t.Fatalf("confirming run: result=%+v written=%v err=%v", result, passwords.written, err)
	}

	// A new password replaces the old one.
	passwords.kept["su_password_test"] = ServicePassword{ID: "row-2", Password: "second-kept-password-0123456789abcdefghij"}
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.PasswordsWritten != 1 {
		t.Fatalf("change run: result=%+v err=%v", result, err)
	}
	if !canBind("second-kept-password-0123456789abcdefghij") || canBind("first-kept-password-0123456789abcdefghijk") {
		t.Fatal("the changed password is not the only one that works")
	}

	// A rebuilt directory gets the same password back.
	if err := directory.DeleteEntry(ctx, dn); err != nil {
		t.Fatal(err)
	}
	result, err = Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.PasswordsWritten != 1 {
		t.Fatalf("rebuild run: result=%+v err=%v", result, err)
	}
	if !canBind("second-kept-password-0123456789abcdefghij") {
		t.Fatal("the recreated entry did not get its password back")
	}
}
