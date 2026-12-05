package ldapreconcile

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/personpassword"
)

var ErrPersonCurrent = personpassword.ErrCurrent
var ErrPersonPolicy = personpassword.ErrDrift
var ErrPersonDirectory = errors.New("person password directory unavailable")

// ErrNotSyncedHere is ErrPersonDirectory while the directory isn't the one
// sync writes to, such as before a root owner agrees to start it there.
var ErrNotSyncedHere = fmt.Errorf("%w: sync hasn't started in this directory", ErrPersonDirectory)

// NativePersonConfig writes people's passwords with Grant's one directory
// account. It reads the policy and people with that account too; WriterDN and
// WriterPassword are the same account's, named for the write they make.
type NativePersonConfig struct {
	Directory                          Config
	WriterDN, WriterPassword, PolicyDN string
}

// NewNativePersonConfig checks that people and service accounts live in
// separate subtrees and that the password policy entry governs people.
// directory must already be valid, which keeps Grant's account out of both.
func NewNativePersonConfig(directory Config, policyDN string) (NativePersonConfig, error) {
	d := directory
	d.UsernameAttribute, d.UserFilter, d.OperationTimeout = "uid", "(objectClass=inetOrgPerson)", 2*time.Second
	c := NativePersonConfig{Directory: d, WriterDN: d.BindDN, WriterPassword: d.BindPassword, PolicyDN: policyDN}
	people, err := ldap.ParseDN(d.UsersBaseDN)
	if err != nil {
		return c, ErrPersonDirectory
	}
	services, err := ldap.ParseDN(d.ServiceAccountsBaseDN)
	if err != nil {
		return c, ErrPersonDirectory
	}
	account, err := ldap.ParseDN(d.BindDN)
	if err != nil {
		return c, ErrPersonDirectory
	}
	policy, err := ldap.ParseDN(policyDN)
	if err != nil {
		return c, errors.New("ldap.password_policy_dn is not a valid DN")
	}
	switch {
	case people.EqualFold(services) || people.AncestorOfFold(services) || services.AncestorOfFold(people):
		return c, errors.New("ldap.users_base_dn and ldap.service_accounts_base_dn must be separate subtrees")
	case account.EqualFold(directoryManager):
		// 389 DS applies no password policy to its root account, so the
		// password rules would silently stop applying to people.
		return c, errors.New("ldap.bind_dn must not be cn=Directory Manager: 389 DS skips the password rules for it")
	case !people.AncestorOfFold(policy):
		return c, errors.New("ldap.password_policy_dn must be below ldap.users_base_dn")
	}
	return c, nil
}

var directoryManager, _ = ldap.ParseDN("cn=Directory Manager")

// DefaultPasswordPolicyDN is where 389 DS's dsconf localpwp addsubtree puts the
// password policy for the people subtree.
func DefaultPasswordPolicyDN(usersBaseDN string) string {
	escape := strings.NewReplacer(`\`, `\5C`, `,`, `\2C`, `=`, `\3D`, `+`, `\2B`, `"`, `\22`, `<`, `\3C`, `>`, `\3E`, `;`, `\3B`)
	return "cn=" + escape.Replace("cn=nsPwPolicyEntry_subtree,"+usersBaseDN) + ",cn=nsPwPolicyContainer," + usersBaseDN
}

type NativePersonPasswordWriter struct {
	config NativePersonConfig
	synced SyncedHere
}

// SyncedHere reports whether sync writes to the directory named identity
// (directoryIdentity): the one it started in.
type SyncedHere func(ctx context.Context, identity string) (bool, error)

// OnlyWhereSynced makes passwords and the password policy go only to the
// directory sync writes to, so a directory Grant was pointed at since gets
// nothing until a root owner agrees to start syncing there.
func (w *NativePersonPasswordWriter) OnlyWhereSynced(synced SyncedHere) { w.synced = synced }

// syncedHere checks conn reaches the directory sync writes to.
func (w *NativePersonPasswordWriter) syncedHere(ctx context.Context, conn *ldap.Conn) error {
	if w.synced == nil {
		return nil
	}
	identity, err := directoryIdentity(ctx, &LDAPDirectory{config: w.config.Directory, conn: conn}, w.config.Directory)
	if err != nil {
		return fmt.Errorf("%w: reading its identity: %v", ErrPersonDirectory, err)
	}
	ok, err := w.synced(ctx, identity)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPersonDirectory, err)
	}
	if !ok {
		return ErrNotSyncedHere
	}
	return nil
}

func NewNativePersonPasswordWriter(c NativePersonConfig) *NativePersonPasswordWriter {
	return &NativePersonPasswordWriter{config: c}
}

func personPolicyAttributes(p personpassword.Policy) map[string]string {
	onoff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	mix, specials := "0", "0"
	if p.RequireMix {
		mix = "1"
	}
	if p.RequireSpecial {
		specials = "1"
	}
	// Grant checks length and character rules itself before every write, so
	// 389 DS syntax checking stays off. With it on, 389 DS also refuses any
	// password containing a word from the person's own entry (username, name,
	// surname, email), which Grant can't explain to them. History and expiry
	// don't depend on syntax checking.
	return map[string]string{
		"passwordMinLength": strconv.Itoa(p.MinimumLength), "passwordCheckSyntax": "off",
		"passwordExp": onoff(p.MaximumAgeSeconds > 0), "passwordMaxAge": strconv.Itoa(p.MaximumAgeSeconds),
		"passwordHistory": onoff(p.HistoryCount > 0), "passwordInHistory": strconv.Itoa(p.HistoryCount),
		"passwordMustChange": "off", "passwordMinAge": "0", "passwordMinCategories": "0",
		"passwordMinDigits": mix, "passwordMinUppers": mix, "passwordMinLowers": mix, "passwordMinSpecials": specials,
		"passwordMinAlphas": "0", "passwordMaxRepeats": "0", "passwordMin8bit": "0",
		"passwordPalindrome": "off", "passwordDictCheck": "off", "passwordUserAttributes": "",
	}
}

func (w *NativePersonPasswordWriter) observer(ctx context.Context) (*ldap.Conn, error) {
	u, err := url.Parse(w.config.Directory.URL)
	if err != nil || u.Scheme != "ldaps" && u.Scheme != "ldap" {
		return nil, ErrPersonDirectory
	}
	conn, err := Dial(ctx, w.config.Directory)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPersonDirectory, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	err = conn.Bind(w.config.Directory.BindDN, w.config.Directory.BindPassword)
	stop()
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: signing in: %v", ErrPersonDirectory, err)
	}
	return conn, nil
}

func personEntry(conn *ldap.Conn, dn string, attrs []string) (*ldap.Entry, error) {
	result, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 2, false, "(objectClass=*)", attrs, nil))
	if err != nil || len(result.Entries) != 1 {
		return nil, ErrPersonDirectory
	}
	return result.Entries[0], nil
}

func (w *NativePersonPasswordWriter) checkPolicy(conn *ldap.Conn, p personpassword.Policy) error {
	want := personPolicyAttributes(p)
	attrs := []string{"passwordAdminDN"}
	for name := range want {
		attrs = append(attrs, name)
	}
	entry, err := personEntry(conn, w.config.PolicyDN, attrs)
	if err != nil {
		return err
	}
	if len(entry.GetAttributeValues("passwordAdminDN")) != 0 {
		return ErrPersonPolicy
	}
	for name, value := range want {
		values := entry.GetAttributeValues(name)
		if value == "" && len(values) == 0 {
			continue
		}
		if len(values) != 1 || !strings.EqualFold(values[0], value) {
			return ErrPersonPolicy
		}
	}
	return nil
}

// ObservePolicy is called even after an earlier successful projection. An
// applied PostgreSQL revision alone cannot authorize a write through drift.
func (w *NativePersonPasswordWriter) ObservePolicy(ctx context.Context, p personpassword.Policy) error {
	conn, err := w.observer(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	return w.checkPolicy(conn, p)
}

// ProjectPolicy only edits the pre-provisioned local policy entry. Installation
// of its subtree association and ACLs belongs to standalone directory preparation.
func (w *NativePersonPasswordWriter) ProjectPolicy(ctx context.Context, p personpassword.Policy) error {
	conn, err := w.observer(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := w.syncedHere(ctx, conn); err != nil {
		return err
	}
	request := ldap.NewModifyRequest(w.config.PolicyDN, nil)
	for name, value := range personPolicyAttributes(p) {
		if value == "" {
			request.Replace(name, []string{})
		} else {
			request.Replace(name, []string{value})
		}
	}
	if err = conn.Modify(request); err != nil {
		return fmt.Errorf("%w: writing the policy entry: %v", ErrPersonDirectory, err)
	}
	return w.checkPolicy(conn, p)
}

func (w *NativePersonPasswordWriter) target(conn *ldap.Conn, username string, p personpassword.Policy) (string, error) {
	// The sign-in timing entry looks like a person to this search, but its
	// password must stay one that nobody knows.
	if username == "" || username == "administrator" || strings.EqualFold(username, application.SignInTimingUsername) {
		return "", ErrPersonDirectory
	}
	if err := w.checkPolicy(conn, p); err != nil {
		return "", err
	}
	d := w.config.Directory
	result, err := conn.Search(ldap.NewSearchRequest(d.UsersBaseDN, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 2, 2, false,
		"(&(objectClass=inetOrgPerson)(uid="+ldap.EscapeFilter(username)+"))", []string{"uid", "pwdPolicySubentry"}, nil))
	if err != nil || len(result.Entries) != 1 {
		return "", ErrPersonDirectory
	}
	e := result.Entries[0]
	expected := "uid=" + ldap.EscapeDN(username) + "," + d.UsersBaseDN
	if !equalDN(e.DN, expected) || len(e.GetAttributeValues("uid")) != 1 || e.GetAttributeValue("uid") != username ||
		len(e.GetAttributeValues("pwdPolicySubentry")) != 1 || !equalDN(e.GetAttributeValue("pwdPolicySubentry"), w.config.PolicyDN) {
		return "", ErrPersonPolicy
	}
	return expected, nil
}

func (w *NativePersonPasswordWriter) VerifyCurrent(ctx context.Context, username, current string, p personpassword.Policy) error {
	if !personpassword.ValidCurrent(current) {
		return ErrPersonCurrent
	}
	conn, err := w.observer(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	dn, err := w.target(conn, username, p)
	if err != nil {
		return err
	}
	person, err := Dial(ctx, w.config.Directory)
	if err != nil {
		return ErrPersonDirectory
	}
	defer person.Close()
	stopPerson := context.AfterFunc(ctx, func() { person.Close() })
	defer stopPerson()
	err = person.Bind(dn, current)
	if err == nil && ctx.Err() == nil {
		return nil
	}
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return ErrPersonCurrent
	}
	return ErrPersonDirectory
}

// WritePassword applies one password write after checking the current password.
// Recovery and enrollment supply an empty current value.
func (w *NativePersonPasswordWriter) WritePassword(ctx context.Context, username, current, next string, p personpassword.Policy) (accountstate.WriteOutcome, error) {
	if err := personpassword.Validate(next, next, p); err != nil {
		return accountstate.Rejected, err
	}
	// Plain LDAP uses Modify, whose request cannot carry the old password.
	if current != "" && !w.config.Directory.StartTLS && !strings.HasPrefix(w.config.Directory.URL, "ldaps://") {
		if err := w.VerifyCurrent(ctx, username, current, p); err != nil {
			return accountstate.NotSent, err
		}
	}
	observer, err := w.observer(ctx)
	if err != nil {
		return accountstate.NotSent, err
	}
	stop := context.AfterFunc(ctx, func() { observer.Close() })
	err = w.syncedHere(ctx, observer)
	var dn string
	if err == nil {
		dn, err = w.target(observer, username, p)
	}
	stop()
	observer.Close()
	if err != nil {
		return accountstate.NotSent, err
	}
	d := w.config.Directory
	d.BindDN = w.config.WriterDN
	d.BindPassword = w.config.WriterPassword
	conn, err := Dial(ctx, d)
	if err != nil {
		return accountstate.NotSent, ErrPersonDirectory
	}
	defer conn.Close()
	stop = context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = conn.Bind(d.BindDN, d.BindPassword); err != nil {
		return accountstate.NotSent, ErrPersonDirectory
	}
	if ctx.Err() != nil {
		return accountstate.NotSent, ErrPersonDirectory
	}
	conn.SetTimeout(accountstate.DirectoryWriteBudget)
	err = writeDirectoryPassword(conn, d, dn, current, next)
	if err == nil && ctx.Err() == nil {
		return accountstate.Succeeded, nil
	}
	if ctx.Err() == nil && definitivePasswordRejection(err) {
		return accountstate.Rejected, ErrPersonDirectory
	}
	return accountstate.Uncertain, ErrPersonDirectory
}

// definitivePasswordRejection reports a directory answer that proves the
// password was not written.
func definitivePasswordRejection(err error) bool {
	var response *ldap.Error
	if !errors.As(err, &response) || response.Packet == nil {
		return false
	}
	switch response.ResultCode {
	case ldap.LDAPResultConstraintViolation, ldap.LDAPResultInsufficientAccessRights,
		ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultInvalidCredentials,
		ldap.LDAPResultNoSuchObject, ldap.LDAPResultConfidentialityRequired,
		ldap.LDAPResultStrongAuthRequired:
		return true
	default:
		return false
	}
}
