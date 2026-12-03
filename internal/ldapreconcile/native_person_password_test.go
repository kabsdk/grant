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
		{func(d *Config, _ *string) { d.BindDN = "uid=grant," + d.UsersBaseDN }, "outside the people"},
		{func(d *Config, _ *string) { d.BindDN = "uid=grant," + d.ServiceAccountsBaseDN }, "outside the people"},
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
