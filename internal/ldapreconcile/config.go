package ldapreconcile

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// PrimaryGroup contains every active user, and its GID is every user's
// gidNumber. It is Grant's built-in g_iam_user.
const PrimaryGroup = "g_iam_user"

// Config is the directory Grant syncs with. Grant owns the user and group
// entries below its bases, and deletes any it did not create.
type Config struct {
	Interval         time.Duration
	RunTimeout       time.Duration
	OperationTimeout time.Duration
	URL              string
	StartTLS         bool
	CAFile           string
	BindDN           string
	BindPassword     string
	UsersBaseDN      string
	// ServiceAccountsBaseDN holds service accounts; it defaults to
	// UsersBaseDN.
	ServiceAccountsBaseDN string
	GroupsBaseDN          string
	UserObjectClasses     []string
	// AllowEmptyGroups keeps groups without members. 389 DS allows a
	// groupOfNames without member; OpenLDAP does not.
	AllowEmptyGroups bool
	// AccountLockAttribute is nsAccountLock for 389 DS, or
	// pwdAccountLockedTime for OpenLDAP's ppolicy overlay. When set, sync
	// also locks disabled accounts against password binds.
	AccountLockAttribute string
	UsernameAttribute    string
	UserFilter           string
	GroupNameAttribute   string
	GroupMemberAttribute string
	GroupFilter          string
	GroupObjectClasses   []string
	PageSize             uint32
}

// DefaultConfig is the directory layout Grant assumes until grant.yaml says
// otherwise: 389 DS with inetOrgPerson people and groupOfNames groups.
func DefaultConfig() Config {
	return Config{
		Interval:             5 * time.Minute,
		RunTimeout:           5 * time.Minute,
		OperationTimeout:     30 * time.Second,
		UsernameAttribute:    "uid",
		UserFilter:           "(objectClass=person)",
		GroupNameAttribute:   "cn",
		GroupMemberAttribute: "member",
		GroupFilter:          "(objectClass=groupOfNames)",
		GroupObjectClasses:   []string{"top", "groupOfNames", "posixGroup"},
		UserObjectClasses:    []string{"top", "inetOrgPerson", "posixAccount", "shadowAccount"},
		PageSize:             500,
	}
}

func (c Config) tlsConfig() (*tls.Config, error) {
	parsed, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	host := parsed.Hostname()
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if c.CAFile == "" {
		return config, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("load system CA pool: %w", err)
	}
	contents, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read ldap.ca_file: %w", err)
	}
	if !roots.AppendCertsFromPEM(contents) {
		return nil, errors.New("ldap.ca_file contains no valid PEM certificates")
	}
	config.RootCAs = roots
	return config, nil
}

// TLSConfig returns the verified client TLS configuration used by every LDAP
// connection, including the separate user bind used for sign-in.
func (c Config) TLSConfig() (*tls.Config, error) {
	return c.tlsConfig()
}

// permanentLock is ppolicy's pwdAccountLockedTime for an account locked until
// an administrator unlocks it.
const permanentLock = "000001010000Z"

// ppolicyLock says whether accounts are locked through OpenLDAP's ppolicy.
func (c Config) ppolicyLock() bool {
	return strings.EqualFold(c.AccountLockAttribute, "pwdAccountLockedTime")
}

// lockValue is what sync writes to lock a disabled account.
func (c Config) lockValue() string {
	if c.ppolicyLock() {
		return permanentLock
	}
	return "true"
}

// Locks says whether a value of the lock attribute keeps the account from
// signing in with its password.
func (c Config) Locks(value string) bool {
	if c.ppolicyLock() {
		return value != ""
	}
	return strings.EqualFold(value, "true")
}
