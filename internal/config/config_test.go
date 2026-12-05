package config

import (
	"html"
	"os"
	"slices"
	"strings"
	"testing"
)

// example is a complete production-shaped file.
const example = `
database:
  url: ${DATABASE_URL}
service_account_encryption_key: ${KEY}
posix_defaults:
  service_shell: /usr/sbin/nologin
reserved_usernames: [postgres]

ldap:
  url: ldaps://ldap.example.org
  bind_dn: uid=grant,ou=system,dc=example,dc=org
  bind_password: ${LDAP_PASSWORD}
  users_base_dn: ou=people,dc=example,dc=org
  service_accounts_base_dn: ou=services,dc=example,dc=org
  groups_base_dn: ou=groups,dc=example,dc=org
  sync:
    interval: 30s

management_ui:
  public_url: https://grant-admin.example.org
  admin_password: ${ADMIN_PASSWORD}
  sign_in:
    method: oidc
    oidc:
      issuer: https://auth.example.org
      client_id: grant-management
      client_secret: ${MANAGEMENT_SECRET}
      force_login: true

selfservice_ui:
  public_url: https://grant.example.org
  listen:
    address: 0.0.0.0
    port: ${SELFSERVICE_PORT:-8443}
  tls:
    cert_file: /etc/grant/tls/fullchain.pem
    key_file: /etc/grant/tls/privkey.pem
  sign_in:
    method: ldap
  mail:
    from: grant@example.org
    smtp: smtp.example.org:465
    tls: implicit
    username: grant
    password: ${SMTP_PASSWORD}
`

var exampleEnvironment = map[string]string{
	"DATABASE_URL": "postgres://grant@db/grant", "KEY": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
	"LDAP_PASSWORD": "directory: secret # not a comment", "ADMIN_PASSWORD": "null",
	"MANAGEMENT_SECRET": "management-secret", "SMTP_PASSWORD": "$mtp",
}

func environment(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) { value, ok := values[name]; return value, ok }
}

func parse(t *testing.T, text string, values map[string]string) (*Config, error) {
	t.Helper()
	return Parse([]byte(text), environment(values))
}

func TestExample(t *testing.T) {
	c, err := parse(t, example, exampleEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgres://grant@db/grant" || c.ServiceAccountKey == nil || c.ServiceShell != "/usr/sbin/nologin" || c.Shell != "" ||
		!slices.Equal(c.ReservedUsernames, []string{"postgres"}) {
		t.Fatalf("global settings: %+v", c)
	}
	// Values are expanded after parsing: YAML syntax inside them stays text.
	if c.LDAP.BindPassword != "directory: secret # not a comment" || c.Management.AdminPassword != "null" {
		t.Fatalf("expanded values changed: %q %q", c.LDAP.BindPassword, c.Management.AdminPassword)
	}
	if c.LDAP.Interval.String() != "30s" || c.LDAP.StartTLS {
		t.Fatalf("ldap: %+v", c.LDAP)
	}
	m := c.Management
	if m.Listen.Address != "127.0.0.1:8080" || m.Listen.TLS() || !m.SecureCookies || m.DatabaseConnections != 8 || !m.AdminPasswordBlocklist {
		t.Fatalf("management: %+v", m)
	}
	if m.SignIn.Method != "oidc" || !m.SignIn.OIDC.ForceLogin || m.SignIn.OIDC.ClientSecret != "management-secret" ||
		m.SignIn.OIDC.RedirectURL != "https://grant-admin.example.org/login/oidc/callback" || m.SignIn.OIDC.UsernameClaim != "preferred_username" {
		t.Fatalf("management sign-in: %+v", m.SignIn)
	}
	s := c.SelfService
	if s.Site.Listen.Address != "0.0.0.0:8443" || !s.Site.Listen.TLS() || len(s.Site.TrustedProxies) != 0 || s.Site.Host != "grant.example.org" {
		t.Fatalf("selfservice site: %+v", s.Site)
	}
	if s.SignIn.Method != "ldap" || s.Mail.Password != "$mtp" || s.Mail.Host != "smtp.example.org" {
		t.Fatalf("selfservice sign-in or mail: %+v %+v", s.SignIn, s.Mail)
	}
	if s.Passwords.WriterDN != c.LDAP.BindDN || s.Passwords.Directory.BindDN != c.LDAP.BindDN ||
		s.Passwords.PolicyDN != `cn=cn\3DnsPwPolicyEntry_subtree\2Cou\3Dpeople\2Cdc\3Dexample\2Cdc\3Dorg,cn=nsPwPolicyContainer,ou=people,dc=example,dc=org` {
		t.Fatalf("password writer: %+v", s.Passwords)
	}
}

func TestEnvironmentVariables(t *testing.T) {
	for _, tc := range []struct {
		value, want string
		values      map[string]string
	}{
		{"${A}", "a", map[string]string{"A": "a"}},
		{"x${A}y${B}", "xayb", map[string]string{"A": "a", "B": "b"}},
		{"${A:-fallback}", "fallback", nil},
		{"${A:-fallback}", "fallback", map[string]string{"A": ""}},
		{"${A:-fallback}", "set", map[string]string{"A": "set"}},
		{"${A}", "", map[string]string{"A": ""}},
		{"cost $$5", "cost $5", nil},
		{"$${A}", "${A}", nil},
		{"no variables", "no variables", nil},
	} {
		got, err := expand(tc.value, environment(tc.values))
		if err != nil || got != tc.want {
			t.Errorf("expand(%q) = %q, %v; want %q", tc.value, got, err, tc.want)
		}
	}
	for _, value := range []string{"$A", "${A", "${}", "${A-B}", "price $", "${MISSING}"} {
		if _, err := expand(value, environment(nil)); err == nil {
			t.Errorf("expand(%q) succeeded", value)
		}
	}
}

func TestMistakesNameTheSettingAndLine(t *testing.T) {
	base := "database:\n  url: postgres://db/grant\nmanagement_ui:\n  public_url: https://grant.example.org\n  admin_password: secret-value\n"
	for _, tc := range []struct {
		name, text, want string
	}{
		{"typo", base + "self_servce:\n  public_url: x\n", "line 6: self_servce is not a setting Grant knows"},
		{"nested typo", base + "  listen:\n    adress: 0.0.0.0\n", "line 7: management_ui.listen.adress is not a setting"},
		{"unset variable", base + "  listen:\n    port: ${PORT}\n", "line 7: management_ui.listen.port: environment variable PORT is not set"},
		{"not a number", base + "  listen:\n    port: http\n", "line 7: management_ui.listen.port must be a whole number"},
		{"not true or false", base + "  admin_password_blocklist: yes\n", "line 6: management_ui.admin_password_blocklist must be true or false"},
		{"old development switch", "development: true\n" + base, "line 1: development is not a setting Grant knows"},
		{"section expected", base + "ldap: ldap://x\n", "line 6: ldap must be a section"},
		{"list expected", base + "selfservice_ui:\n  trusted_proxies: 10.0.0.0/8\n", "line 7: selfservice_ui.trusted_proxies must be a list"},
		{"no database", "management_ui:\n  public_url: https://grant.example.org\n  admin_password: x\n", "database.url is required"},
		{"no admin password", "database:\n  url: x\nmanagement_ui:\n  public_url: https://grant.example.org\n", "management_ui.admin_password is required"},
		{"no public URL", "database:\n  url: x\nmanagement_ui:\n  admin_password: x\n", "management_ui.public_url"},
		{"public URL with a path", "database:\n  url: x\nmanagement_ui:\n  public_url: https://grant.example.org/admin\n  admin_password: x\n", "management_ui.public_url"},
		{"no ldap section", base, "the ldap section is required"},
		{"two methods", base + "  sign_in:\n    method: ldap,oidc\n", "management_ui.sign_in.method must be ldap or oidc"},
		{"OIDC without its section", base + "  sign_in:\n    method: oidc\n", "needs the management_ui.sign_in.oidc section"},
		{"bad key", base + "service_account_encryption_key: c2hvcnQ=\n", "must be 32 bytes"},
		{"unsafe lock attribute", base + "ldap:\n  account_lock_attribute: userPassword\n", "ldap.account_lock_attribute must be nsAccountLock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(t, tc.text, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "secret-value") || strings.Contains(err.Error(), "c2hvcnQ") {
				t.Fatal("error shows a secret:", err)
			}
		})
	}
}

// Plain HTTP follows from the public URL. Plain LDAP carries passwords, so it
// has to be asked for: an ldap:// URL alone means STARTTLS.
func TestPlainHTTPNeedsNoSwitchAndPlainLDAPAnExplicitOne(t *testing.T) {
	text := `
database:
  url: x
ldap:
  url: ldap://ldap:389
  start_tls: false
  bind_dn: uid=grant,ou=system,dc=test
  bind_password: x
  users_base_dn: ou=people,dc=test
  service_accounts_base_dn: ou=services,dc=test
  groups_base_dn: ou=groups,dc=test
management_ui:
  public_url: http://grant-admin.example.test
  listen:
    address: 0.0.0.0
  admin_password: x
selfservice_ui:
  public_url: http://127.0.0.1:8081
  listen:
    address: 0.0.0.0
  sign_in:
    method: oidc
    oidc:
      issuer: http://127.0.0.1:9000
      client_id: grant
      client_secret: x
  mail:
    from: grant@example.test
    smtp: mailpit:1025
    tls: none
`
	c, err := parse(t, text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Management.SecureCookies || !c.SelfService.Site.PlainHTTP || c.LDAP.StartTLS {
		t.Fatalf("plain HTTP: %+v %+v", c.Management, c.SelfService.Site)
	}
	if c.SignInHistoryDays != 90 || c.SelfService.SignIn.OIDC.RequiredACR != nil {
		t.Fatalf("defaults: %d days of sign-in history, required_acr %v", c.SignInHistoryDays, c.SelfService.SignIn.OIDC.RequiredACR)
	}
	if kept, err := parse(t, text+"history:\n  sign_in_days: 30\n", nil); err != nil || kept.SignInHistoryDays != 30 {
		t.Fatalf("history.sign_in_days: %v", err)
	}
	if acr, err := parse(t, strings.Replace(text, "      client_secret: x\n", "      client_secret: x\n      required_acr: [mfa, phrh]\n", 1), nil); err != nil ||
		strings.Join(acr.SelfService.SignIn.OIDC.RequiredACR, " ") != "mfa phrh" {
		t.Fatalf("required_acr: %v", err)
	}
	if named, err := parse(t, strings.Replace(text, "    tls: none\n", "    tls: none\n    organization: Example Ltd\n", 1), nil); err != nil ||
		named.SelfService.Mail.Organization != "Example Ltd" || c.SelfService.Mail.Organization != "" {
		t.Fatalf("organization: %v", err)
	}
	upgraded, err := parse(t, strings.Replace(text, "  start_tls: false\n", "", 1), nil)
	if err != nil || !upgraded.LDAP.StartTLS {
		t.Fatalf("ldap:// without start_tls must use STARTTLS: %+v %v", upgraded.LDAP, err)
	}
	// Grant always syncs. The section only tunes it, so leaving it out and
	// naming it with nothing below it both mean the defaults.
	for _, section := range []string{"", "  sync:\n"} {
		synced, err := parse(t, strings.Replace(text, "  start_tls: false\n", section, 1), nil)
		if err != nil || synced.LDAP.Interval.String() != "5m0s" {
			t.Fatalf("sync section %q: %+v %v", section, synced, err)
		}
	}
	if c.SelfService.SignIn.OIDC.RedirectURL != "http://127.0.0.1:8081/login/oidc/callback" {
		t.Fatal("selfservice callback:", c.SelfService.SignIn.OIDC.RedirectURL)
	}
	for _, change := range []struct{ old, new, want string }{
		{"http://127.0.0.1:8081", "ftp://127.0.0.1:8081", "selfservice_ui.public_url"},
		{"uid=grant,ou=system,dc=test", "cn=Directory Manager", "must not be cn=Directory Manager"},
		{"uid=grant,ou=system,dc=test", "uid=grant,ou=people,dc=test", "bind_dn must be outside Grant's bases"},
		{"ou=services,dc=test", "ou=people,dc=test", "separate subtrees"},
		{"    method: oidc\n", "    method: ldap\n", "selfservice_ui.sign_in.oidc is only used with method: oidc"},
		{"      client_secret: x\n", "", "selfservice_ui.sign_in.oidc.client_secret is required"},
		{"    tls: none\n", "    tls: invalid\n", "selfservice_ui.mail.tls"},
		{"    tls: none\n", "    tls: none\n    organization: \" Example\"\n", "selfservice_ui.mail.organization"},
		{"    tls: none\n", "    tls: none\n    organization: " + strings.Repeat("x", 65) + "\n", "selfservice_ui.mail.organization"},
		{"  groups_base_dn: ou=groups,dc=test\n", "", "ldap.groups_base_dn is required"},
		{"    tls: none\n", "    tls: none\nhistory:\n  sign_in_days: 4000\n", "history.sign_in_days must be between 1 and 3650"},
		{"      client_secret: x\n", "      client_secret: x\n      required_acr: [\"two words\"]\n", "selfservice_ui.sign_in.oidc.required_acr"},
		{"  url: ldap://ldap:389\n", "  url: ldap://ldap:389\n  sync:\n    mode: additive\n",
			"ldap.sync.mode was removed: Grant now always corrects and deletes"},
		{"  url: ldap://ldap:389\n", "  url: ldap://ldap:389\n  sync:\n    mode: authoritative\n", "Delete this line"},
		{"  url: ldap://ldap:389\n", "  url: ldap://ldap:389\n  sync:\n    max_removals_per_run: 50\n",
			"ldap.sync.max_removals_per_run was removed: a run makes every change"},
	} {
		if !strings.Contains(text, change.old) {
			t.Fatal("test text lacks", change.old)
		}
		_, err := parse(t, strings.Replace(text, change.old, change.new, 1), nil)
		if err == nil || !strings.Contains(err.Error(), change.want) {
			t.Errorf("%q → %q: error = %v, want %q", change.old, change.new, err, change.want)
		}
	}
}

func TestSelfServiceNeedsTLSOrAProxy(t *testing.T) {
	text := strings.Replace(example, "  tls:\n    cert_file: /etc/grant/tls/fullchain.pem\n    key_file: /etc/grant/tls/privkey.pem\n", "", 1)
	if _, err := parse(t, text, exampleEnvironment); err == nil || !strings.Contains(err.Error(), "selfservice_ui.trusted_proxies is required") {
		t.Fatal("no TLS and no proxy:", err)
	}
	text = strings.Replace(text, "  sign_in:\n    method: ldap\n", "  trusted_proxies:\n    - 10.0.0.0/8\n  sign_in:\n    method: ldap\n", 1)
	c, err := parse(t, text, exampleEnvironment)
	if err != nil || len(c.SelfService.Site.TrustedProxies) != 1 {
		t.Fatal("behind a proxy:", err)
	}
}

// The manual shows a complete production file, so it must be one Grant
// accepts, and it must keep every connection encrypted.
func TestDeploymentGuideSettingsAreValid(t *testing.T) {
	manual, err := os.ReadFile("../../website/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(manual), `<code id="grant-yaml">`)
	if !found {
		t.Fatal("the manual shows no grant.yaml")
	}
	block, _, _ := strings.Cut(rest, "</code>")
	settings := html.UnescapeString(block)
	c, err := parse(t, settings, map[string]string{
		"GRANT_DATABASE_URL":                   "postgres://grant:secret@db.example.org:5432/grant?sslmode=require",
		"GRANT_SERVICE_ACCOUNT_ENCRYPTION_KEY": "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
		"GRANT_LDAP_PASSWORD":                  "directory-password",
		"GRANT_ADMIN_PASSWORD":                 "recovery-password",
		"GRANT_SMTP_PASSWORD":                  "relay-password",
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.SelfService == nil || !c.Management.Listen.TLS() || !c.SelfService.Site.Listen.TLS() || !strings.HasPrefix(c.LDAP.URL, "ldaps://") || c.SelfService.Mail.TLSMode == "none" {
		t.Fatalf("the deployment guide must keep every connection encrypted: %+v", c)
	}
	if c.LDAP.AccountLockAttribute != "nsAccountLock" || !c.LDAP.AllowEmptyGroups {
		t.Fatal("the deployment guide lost the settings 389 DS needs")
	}
}

func TestWorkingExampleSettingsAreValid(t *testing.T) {
	c, err := Load("../../examples/grant.yaml", environment(map[string]string{
		"GRANT_DATABASE_URL":                   "postgres://grant_dev:grant_dev_only@postgres:5432/grant_dev?sslmode=disable",
		"GRANT_LDAP_PASSWORD":                  "grant-example-directory-account",
		"GRANT_ADMIN_PASSWORD":                 "grant-admin-dev-only",
		"GRANT_SERVICE_ACCOUNT_ENCRYPTION_KEY": "ysVZWALUWM8f0VD/VXxsry0VmmIPs+4v5Aze1Bkm9Us=",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.SelfService == nil || c.Management.SignIn.Method != "ldap" || c.LDAP.GroupsBaseDN == "" || c.ServiceAccountKey == nil {
		t.Fatalf("example stack: %+v", c)
	}
	if c.LDAP.AccountLockAttribute != "nsAccountLock" {
		t.Fatal("working example lost directory lifecycle configuration")
	}
	if c.LDAP.StartTLS || !strings.HasPrefix(c.LDAP.URL, "ldap://") || c.SelfService.Mail.TLSMode != "none" || c.Management.SecureCookies || !c.SelfService.Site.PlainHTTP {
		t.Fatal("demo connections must not use TLS")
	}
}

// time_zone takes a zone's name; unset, times are in UTC.
func TestTimeZone(t *testing.T) {
	c, err := parse(t, example, exampleEnvironment)
	if err != nil || c.TimeZone != nil {
		t.Fatalf("unset: %v %v", c.TimeZone, err)
	}
	c, err = parse(t, example+"time_zone: Europe/Copenhagen\n", exampleEnvironment)
	if err != nil || c.TimeZone == nil || c.TimeZone.String() != "Europe/Copenhagen" {
		t.Fatalf("Europe/Copenhagen: %v %v", c.TimeZone, err)
	}
	for _, zone := range []string{"Local", "Europe/Atlantis", "CET+1"} {
		if _, err := parse(t, example+"time_zone: "+zone+"\n", exampleEnvironment); err == nil || !strings.Contains(err.Error(), "time_zone must be a time zone name") {
			t.Errorf("%s: %v", zone, err)
		}
	}
}
