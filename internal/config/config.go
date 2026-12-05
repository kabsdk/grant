// Package config reads grant.yaml, the one place Grant's settings live.
//
// Any value may use environment variables: ${NAME} becomes NAME's value,
// ${NAME:-fallback} uses fallback when NAME is unset or empty, and $$ is a
// literal $. Grant expands each value after reading the YAML, so a value can't
// change the file's structure, and an unset variable without a fallback stops
// Grant with its name. Unknown settings stop Grant too, so a typo is never
// silently ignored.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ldap "github.com/go-ldap/ldap/v3"

	"grant/internal/accountconfig"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/ldapreconcile"
	"grant/internal/listen"
	"grant/internal/passwordkey"
	"grant/internal/signin"
)

// DefaultPath is where grant looks for its settings without --config.
const DefaultPath = "/etc/grant/grant.yaml"

// Config is grant.yaml, checked.
type Config struct {
	DatabaseURL string
	// ServiceAccountKey is nil without service_account_encryption_key; Grant
	// then can't make, show or write service-account passwords.
	ServiceAccountKey *passwordkey.Key
	// POSIXIDMin and POSIXIDMax are 0 when unset.
	POSIXIDMin, POSIXIDMax int
	// HomeBase, Shell and ServiceShell are posix_defaults, empty when unset.
	HomeBase, Shell, ServiceShell string
	// ReservedUsernames are refused for new accounts, besides the system
	// accounts Grant always refuses.
	ReservedUsernames []string
	// LDAP is the directory Grant publishes to and always syncs with.
	LDAP        ldapreconcile.Config
	Management  Management
	SelfService *SelfService
	// SignInHistoryDays is how long history keeps sign-in events.
	SignInHistoryDays int
	// TimeZone is time_zone: the zone both sites and mail show times in.
	// Nil is UTC.
	TimeZone *time.Location
}

// DefaultSignInHistoryDays is CIS Controls 8.10's minimum for audit logs.
const DefaultSignInHistoryDays = 90

type Management struct {
	PublicURL     string
	Listen        listen.Settings
	SecureCookies bool
	AdminPassword string
	// AdminPasswordMinLength is 0 when unset.
	AdminPasswordMinLength int
	AdminPasswordBlocklist bool
	// SignIn.Method is empty when only the built-in administrator signs in.
	SignIn              signin.Configuration
	DatabaseConnections int32
	// TrustedProxies are the reverse proxies whose X-Forwarded-For names the
	// visitor; empty when visitors connect to Grant directly.
	TrustedProxies []netip.Prefix
}

type SelfService struct {
	Site   accountconfig.Config
	SignIn signin.Configuration
	Mail   *accountmail.SMTP
	// Passwords writes people's passwords with the ldap account.
	Passwords ldapreconcile.NativePersonConfig
}

// Load reads and checks the settings file at path.
func Load(path string, getenv func(string) (string, bool)) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the settings file: %w", err)
	}
	c, err := Parse(data, getenv)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse checks the contents of a settings file.
func Parse(data []byte, getenv func(string) (string, bool)) (*Config, error) {
	f, err := decode(data, getenv)
	if err != nil {
		return nil, err
	}
	c := &Config{DatabaseURL: f.Database.URL, POSIXIDMin: f.POSIXIDs.Min, POSIXIDMax: f.POSIXIDs.Max,
		HomeBase: f.POSIXDefaults.HomeBase, Shell: f.POSIXDefaults.Shell, ServiceShell: f.POSIXDefaults.ServiceShell,
		ReservedUsernames: f.ReservedUsernames, SignInHistoryDays: f.History.SignInDays}
	if f.TimeZone != "" {
		zone, err := time.LoadLocation(f.TimeZone)
		if err != nil || f.TimeZone == "Local" {
			return nil, fmt.Errorf("time_zone must be a time zone name such as Europe/Copenhagen or UTC")
		}
		c.TimeZone = zone
	}
	if c.SignInHistoryDays == 0 {
		c.SignInHistoryDays = DefaultSignInHistoryDays
	}
	if c.SignInHistoryDays < 1 || c.SignInHistoryDays > 3650 {
		return nil, errors.New("history.sign_in_days must be between 1 and 3650")
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("database.url is required")
	}
	if f.ServiceAccountEncryptionKey != "" {
		if c.ServiceAccountKey, err = passwordkey.Parse(f.ServiceAccountEncryptionKey); err != nil {
			return nil, err
		}
	}
	if c.Management, err = managementSite(f.Management, f.Database); err != nil {
		return nil, err
	}
	if f.LDAP == nil {
		return nil, errors.New("the ldap section is required: Grant publishes its users and groups there")
	}
	d, err := directory(*f.LDAP)
	if err != nil {
		return nil, err
	}
	c.LDAP = *d
	if f.SelfService != nil {
		if c.SelfService, err = selfServiceSite(*f.SelfService, f.Database, c.LDAP, f.LDAP.PasswordPolicyDN); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// setting is one named value, checked in the order listed.
type setting struct{ name, value string }

var (
	ldapAttributeName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$`)
	ldapSchemaName    = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*|[0-9]+(\.[0-9]+)+)$`)
)

func directory(s ldapSection) (*ldapreconcile.Config, error) {
	c := ldapreconcile.DefaultConfig()
	c.URL, c.CAFile, c.BindDN, c.BindPassword = s.URL, s.CAFile, s.BindDN, s.BindPassword
	c.UsersBaseDN, c.GroupsBaseDN, c.ServiceAccountsBaseDN = s.UsersBaseDN, s.GroupsBaseDN, s.ServiceAccountsBaseDN
	c.AllowEmptyGroups = s.AllowEmptyGroups
	c.AccountLockAttribute = s.AccountLockAttribute
	if c.AccountLockAttribute != "" && c.AccountLockAttribute != "nsAccountLock" && c.AccountLockAttribute != "pwdAccountLockedTime" {
		return nil, errors.New("ldap.account_lock_attribute must be nsAccountLock (389 DS), pwdAccountLockedTime (OpenLDAP with ppolicy), or omitted")
	}
	if c.ServiceAccountsBaseDN == "" {
		c.ServiceAccountsBaseDN = c.UsersBaseDN
	}
	for _, setting := range []struct {
		value  string
		target *string
	}{
		{s.UsernameAttribute, &c.UsernameAttribute}, {s.UserFilter, &c.UserFilter},
		{s.GroupNameAttribute, &c.GroupNameAttribute}, {s.GroupMemberAttribute, &c.GroupMemberAttribute},
		{s.GroupFilter, &c.GroupFilter},
	} {
		if setting.value != "" {
			*setting.target = setting.value
		}
	}
	if s.UserObjectClasses != nil {
		c.UserObjectClasses = s.UserObjectClasses
	}
	if s.GroupObjectClasses != nil {
		c.GroupObjectClasses = s.GroupObjectClasses
	}
	if s.PageSize != 0 {
		if s.PageSize < 1 || s.PageSize > 5000 {
			return nil, errors.New("ldap.page_size must be from 1 to 5000")
		}
		c.PageSize = uint32(s.PageSize)
	}
	var err error
	if c.OperationTimeout, err = duration("ldap.operation_timeout", s.OperationTimeout, c.OperationTimeout, time.Second); err != nil {
		return nil, err
	}

	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return nil, errors.New("ldap.url must be an ldap:// or ldaps:// server URL without credentials, path or query")
	}
	// Plain LDAP carries people's passwords in clear text, so an ldap:// URL
	// upgrades to TLS unless grant.yaml switches that off in so many words.
	c.StartTLS = u.Scheme == "ldap"
	if s.StartTLS != nil {
		c.StartTLS = *s.StartTLS
	}
	if u.Scheme == "ldaps" && c.StartTLS {
		return nil, errors.New("ldap.start_tls can't be used with ldaps://")
	}
	for _, s := range []setting{{"ldap.bind_dn", c.BindDN}, {"ldap.bind_password", c.BindPassword}, {"ldap.users_base_dn", c.UsersBaseDN}, {"ldap.groups_base_dn", c.GroupsBaseDN}} {
		if s.value == "" {
			return nil, fmt.Errorf("%s is required", s.name)
		}
	}
	for _, s := range []setting{
		{"ldap.username_attribute", c.UsernameAttribute},
		{"ldap.group_name_attribute", c.GroupNameAttribute},
		{"ldap.group_member_attribute", c.GroupMemberAttribute},
	} {
		if !ldapAttributeName.MatchString(s.value) {
			return nil, fmt.Errorf("%s is not a valid LDAP attribute name", s.name)
		}
	}
	for _, list := range []struct {
		name    string
		classes []string
	}{{"ldap.user_object_classes", c.UserObjectClasses}, {"ldap.group_object_classes", c.GroupObjectClasses}} {
		if len(list.classes) == 0 {
			return nil, fmt.Errorf("%s must list at least one object class", list.name)
		}
		for _, class := range list.classes {
			if !ldapSchemaName.MatchString(class) {
				return nil, fmt.Errorf("%s has an invalid object class %q", list.name, class)
			}
		}
	}
	for _, s := range []setting{
		{"ldap.bind_dn", c.BindDN}, {"ldap.users_base_dn", c.UsersBaseDN},
		{"ldap.service_accounts_base_dn", c.ServiceAccountsBaseDN}, {"ldap.groups_base_dn", c.GroupsBaseDN},
	} {
		if _, err := ldap.ParseDN(s.value); s.value != "" && err != nil {
			return nil, fmt.Errorf("%s is not a valid DN", s.name)
		}
	}
	if err := c.CheckSubtrees(); err != nil {
		return nil, err
	}
	for _, s := range []setting{{"ldap.user_filter", c.UserFilter}, {"ldap.group_filter", c.GroupFilter}} {
		if _, err := ldap.CompileFilter(s.value); err != nil || !strings.HasPrefix(s.value, "(") || !strings.HasSuffix(s.value, ")") {
			return nil, fmt.Errorf("%s must be a parenthesized LDAP filter", s.name)
		}
	}

	if c.Interval, err = duration("ldap.sync.interval", s.Sync.Interval, c.Interval, 10*time.Second); err != nil {
		return nil, err
	}
	if c.RunTimeout, err = duration("ldap.sync.run_timeout", s.Sync.RunTimeout, c.RunTimeout, 10*time.Second); err != nil {
		return nil, err
	}
	return &c, nil
}

func duration(name, value string, fallback, minimum time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < minimum {
		return 0, fmt.Errorf("%s must be a duration of at least %s, such as 30s or 5m", name, minimum)
	}
	return d, nil
}

func site(name string, l listenSection, t *tlsSection, defaultPort int) (listen.Settings, error) {
	if l.Address == "" {
		l.Address = "127.0.0.1"
	}
	if l.Port == 0 {
		l.Port = defaultPort
	}
	var certFile, keyFile string
	if t != nil {
		certFile, keyFile = t.CertFile, t.KeyFile
	}
	return listen.New(name, l.Address, l.Port, certFile, keyFile)
}

func managementSite(m management, d database) (Management, error) {
	c := Management{PublicURL: m.PublicURL, AdminPassword: m.AdminPassword, AdminPasswordMinLength: m.AdminPasswordMinLength, AdminPasswordBlocklist: true}
	if m.AdminPasswordBlocklist != nil {
		c.AdminPasswordBlocklist = *m.AdminPasswordBlocklist
	}
	var err error
	if c.Listen, err = site("management_ui", m.Listen, m.TLS, 8080); err != nil {
		return c, err
	}
	u, err := p.OriginURL(m.PublicURL)
	if err != nil {
		return c, errors.New("management_ui.public_url must be an http:// or https:// URL without a path")
	}
	c.SecureCookies = u.Scheme == "https"
	if c.Listen.TLS() && !c.SecureCookies {
		return c, errors.New("management_ui.public_url must be https:// when Grant serves TLS itself")
	}
	if c.AdminPassword == "" {
		return c, errors.New("management_ui.admin_password is required")
	}
	if c.TrustedProxies, err = listen.Proxies("management_ui.trusted_proxies", m.TrustedProxies); err != nil {
		return c, err
	}
	c.DatabaseConnections = 8
	if d.ManagementConnections != 0 {
		if d.ManagementConnections < 4 || d.ManagementConnections > 64 {
			return c, errors.New("database.management_connections must be from 4 to 64")
		}
		c.DatabaseConnections = int32(d.ManagementConnections)
	}
	if m.SignIn != nil {
		if c.SignIn, err = signIn("management_ui.sign_in", *m.SignIn, m.PublicURL); err != nil {
			return c, err
		}
	}
	return c, nil
}

func selfServiceSite(s selfService, d database, directory ldapreconcile.Config, policyDN string) (*SelfService, error) {
	listener, err := site("selfservice_ui", s.Listen, s.TLS, 8081)
	if err != nil {
		return nil, err
	}
	c := &SelfService{}
	if c.Site, err = accountconfig.New(accountconfig.Settings{PublicURL: s.PublicURL, Listen: listener,
		TrustedProxies: s.TrustedProxies, Concurrency: s.Concurrency, MaxConnections: s.MaxConnections,
		DatabaseConnections: d.SelfServiceConnections}); err != nil {
		return nil, err
	}
	if s.SignIn.Method == "" {
		return nil, errors.New("selfservice_ui.sign_in.method is required: ldap or oidc")
	}
	if c.SignIn, err = signIn("selfservice_ui.sign_in", s.SignIn, s.PublicURL); err != nil {
		return nil, err
	}
	c.Site.SignInMethod, c.Site.ProviderName = c.SignIn.Method, c.SignIn.OIDC.ProviderName
	if c.Mail, err = accountmail.NewSMTP(s.Mail.SMTP, s.Mail.TLS, s.Mail.From, s.Mail.Username, s.Mail.Password); err != nil {
		return nil, err
	}
	if org := s.Mail.Organization; utf8.RuneCountInString(org) > 64 || strings.TrimSpace(org) != org ||
		strings.IndexFunc(org, unicode.IsControl) >= 0 {
		return nil, errors.New("selfservice_ui.mail.organization must be a name of at most 64 characters, such as Example")
	}
	c.Mail.Organization = s.Mail.Organization
	c.Site.Organization = s.Mail.Organization
	if policyDN == "" {
		policyDN = ldapreconcile.DefaultPasswordPolicyDN(directory.UsersBaseDN)
	}
	if c.Passwords, err = ldapreconcile.NewNativePersonConfig(directory, policyDN); err != nil {
		return nil, err
	}
	return c, nil
}

// signIn reads one site's sign_in section. The OIDC redirect URL is the
// site's own callback, so it is never configured separately.
func signIn(name string, s signInSection, publicURL string) (signin.Configuration, error) {
	c := signin.Configuration{Method: s.Method}
	switch s.Method {
	case signin.MethodLDAP:
		if s.OIDC != nil {
			return c, fmt.Errorf("%s.oidc is only used with method: oidc", name)
		}
		return c, nil
	case signin.MethodOIDC:
	default:
		return c, fmt.Errorf("%s.method must be ldap or oidc", name)
	}
	if s.OIDC == nil {
		return c, fmt.Errorf("%s.method is oidc, which needs the %[1]s.oidc section", name)
	}
	o := *s.OIDC
	c.OIDC = signin.OIDCConfig{Issuer: o.Issuer, ClientID: o.ClientID, ClientSecret: o.ClientSecret,
		RedirectURL: strings.TrimSuffix(publicURL, "/") + "/login/oidc/callback", UsernameClaim: o.UsernameClaim,
		ProviderName: o.ProviderName, ForceLogin: o.ForceLogin, RequiredACR: o.RequiredACR}
	if c.OIDC.UsernameClaim == "" {
		c.OIDC.UsernameClaim = "preferred_username"
	}
	if c.OIDC.ProviderName == "" {
		c.OIDC.ProviderName = "single sign-on"
	}
	for _, s := range []setting{{"issuer", o.Issuer}, {"client_id", o.ClientID}, {"client_secret", o.ClientSecret}} {
		if s.value == "" {
			return c, fmt.Errorf("%s.oidc.%s is required", name, s.name)
		}
	}
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
		return c, fmt.Errorf("%s.oidc.issuer must be an http:// or https:// URL", name)
	}
	// Each value goes into acr_values, which spaces separate.
	for _, value := range o.RequiredACR {
		if value == "" || len(value) > 200 || strings.IndexFunc(value, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
			return c, fmt.Errorf("%s.oidc.required_acr must list values without spaces, such as phr", name)
		}
	}
	return c, nil
}
