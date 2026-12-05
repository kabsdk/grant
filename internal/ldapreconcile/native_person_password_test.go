package ldapreconcile

import (
	"strings"
	"testing"
)

func TestNativePersonConfigurationKeepsAccountsApart(t *testing.T) {
	directory := DefaultConfig()
	directory.URL = "ldap://directory.example.test:389"
	directory.BindDN, directory.BindPassword = "uid=grant,ou=system,dc=example,dc=test", "fixture password"
	directory.UsersBaseDN, directory.ServiceAccountsBaseDN = "ou=people,dc=example,dc=test", "ou=services,dc=example,dc=test"
	policy := DefaultPasswordPolicyDN(directory.UsersBaseDN)
	c, err := NewNativePersonConfig(directory, policy)
	if err != nil {
		t.Fatal("safe configuration refused:", err)
	}
	if c.WriterDN != directory.BindDN || c.WriterPassword != directory.BindPassword || c.Directory.OperationTimeout.Seconds() != 2 {
		t.Fatalf("the one account does not write passwords: %+v", c)
	}
	for _, tc := range []struct {
		change func(*Config, *string)
		want   string
	}{
		{func(d *Config, _ *string) { d.ServiceAccountsBaseDN = d.UsersBaseDN }, "separate subtrees"},
		{func(d *Config, _ *string) { d.ServiceAccountsBaseDN = "ou=services," + d.UsersBaseDN }, "separate subtrees"},
		{func(d *Config, _ *string) { d.BindDN = "CN=directory manager" }, "Directory Manager"},
		{func(d *Config, p *string) { *p = "cn=policy," + d.ServiceAccountsBaseDN }, "below ldap.users_base_dn"},
	} {
		d, p := directory, policy
		tc.change(&d, &p)
		if _, err := NewNativePersonConfig(d, p); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error = %v, want %q", err, tc.want)
		}
	}
}

// Sync deletes what it didn't make below its bases, so every configuration
// keeps the bases apart and Grant's own account out of them.
func TestSubtreesStayApart(t *testing.T) {
	c := testConfig()
	c.BindDN = "uid=grant,ou=system,dc=example,dc=test"
	c.UsersBaseDN, c.ServiceAccountsBaseDN, c.GroupsBaseDN = "ou=people,dc=example,dc=test", "ou=people,dc=example,dc=test", "ou=groups,dc=example,dc=test"
	if err := c.CheckSubtrees(); err != nil {
		t.Fatal("people and service accounts in one base:", err)
	}
	for _, tc := range []struct {
		change func(*Config)
		want   string
	}{
		{func(c *Config) { c.ServiceAccountsBaseDN = "ou=services," + c.UsersBaseDN }, "ldap.users_base_dn itself or a separate subtree"},
		{func(c *Config) { c.GroupsBaseDN = "OU=People,dc=example,dc=test" }, "groups_base_dn must be a separate subtree"},
		{func(c *Config) { c.GroupsBaseDN = "dc=example,dc=test" }, "groups_base_dn must be a separate subtree"},
		{func(c *Config) { c.BindDN = "uid=grant," + c.UsersBaseDN }, "bind_dn must be outside Grant's bases"},
		{func(c *Config) { c.BindDN = "cn=grant," + c.GroupsBaseDN }, "bind_dn must be outside Grant's bases"},
	} {
		changed := c
		tc.change(&changed)
		if err := changed.CheckSubtrees(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("error = %v, want %q", err, tc.want)
		}
	}
}
