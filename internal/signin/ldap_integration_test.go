package signin

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"grant/internal/ldapreconcile"
	"grant/internal/testenv"
)

func TestLDAPPasswordVerifierIntegration(t *testing.T) {
	ldapURL := testenv.Require(t, "GRANT_TEST_LDAP_URL")
	configuredBase := requiredLDAPTestEnvironment(t, "GRANT_TEST_LDAP_USERS_BASE_DN")
	comma := strings.Index(configuredBase, ",")
	if comma < 0 {
		t.Fatalf("GRANT_TEST_LDAP_USERS_BASE_DN has no suffix: %q", configuredBase)
	}
	root := "ou=signin-integration," + configuredBase[comma+1:]
	people := "ou=people," + root
	config := ldapreconcile.Config{
		URL: ldapURL, CAFile: os.Getenv("GRANT_TEST_LDAP_CA_FILE"),
		BindDN:       requiredLDAPTestEnvironment(t, "GRANT_TEST_LDAP_BIND_DN"),
		BindPassword: requiredLDAPTestEnvironment(t, "GRANT_TEST_LDAP_BIND_PASSWORD"),
		UsersBaseDN:  people, ServiceAccountsBaseDN: people, GroupsBaseDN: "ou=groups," + root,
		UsernameAttribute: "uid", UserFilter: "(objectClass=person)", PageSize: 100,
		OperationTimeout: 5 * time.Second,
	}
	parsed, err := url.Parse(ldapURL)
	if err != nil {
		t.Fatal(err)
	}
	config.StartTLS = parsed.Scheme == "ldap" && os.Getenv("GRANT_TEST_LDAP_START_TLS") != "false"
	// The repository's development OpenLDAP intentionally uses unencrypted
	// loopback LDAP. Other fixtures can opt into STARTTLS or use LDAPS.
	if strings.HasPrefix(ldapURL, "ldap://127.0.0.1:") {
		config.StartTLS = false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	directory, err := ldapreconcile.Connect(ctx, config)
	if err != nil {
		t.Fatalf("connect to LDAP: %v", err)
	}
	defer directory.Close()
	special := `literal*)(uid=*)`
	dn := "cn=filter-test," + people
	_ = directory.DeleteEntry(ctx, dn)
	for _, dn := range []string{people, root} {
		_ = directory.DeleteEntry(ctx, dn)
	}
	if err := directory.AddEntry(ctx, root, []string{"organizationalUnit"}, map[string][]string{"ou": {"signin-integration"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AddEntry(ctx, people, []string{"organizationalUnit"}, map[string][]string{"ou": {"people"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AddEntry(ctx, dn, []string{"top", "inetOrgPerson"}, map[string][]string{
		"uid": {special}, "cn": {"Filter Test"}, "sn": {"Test"},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = directory.DeleteEntry(context.Background(), dn)
		_ = directory.DeleteEntry(context.Background(), people)
		_ = directory.DeleteEntry(context.Background(), root)
	}()
	if err := directory.SetPassword(ctx, dn, "correct LDAP password"); err != nil {
		t.Fatalf("set LDAP password: %v", err)
	}

	verifier := NewLDAPPasswordVerifier(config)
	if err := verifier.VerifyPassword(ctx, special, "correct LDAP password"); err != nil {
		t.Fatalf("special username: %v", err)
	}
	if err := verifier.VerifyPassword(ctx, special, "wrong LDAP password"); err == nil {
		t.Fatal("wrong LDAP password was accepted")
	}
	if err := verifier.VerifyPassword(ctx, `*)(uid=*)`, "correct LDAP password"); err == nil {
		t.Fatal("filter injection username found an LDAP entry")
	}
}

func requiredLDAPTestEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s must be set when GRANT_TEST_LDAP_URL is set", name)
	}
	return value
}
