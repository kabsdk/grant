package signin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/ldapreconcile"

	ldap "github.com/go-ldap/ldap/v3"
)

// LDAPPasswordVerifier searches with Grant's bind account and verifies the
// password on a second connection as the person, using the configured transport.
// An error that isn't the directory refusing the password wraps
// accountstate.ErrDirectoryUnavailable.
type LDAPPasswordVerifier struct {
	config ldapreconcile.Config
}

func NewLDAPPasswordVerifier(config ldapreconcile.Config) *LDAPPasswordVerifier {
	return &LDAPPasswordVerifier{config: config}
}

func (v *LDAPPasswordVerifier) VerifyPassword(ctx context.Context, username, password string) error {
	if password == "" {
		return errors.New("refusing an empty LDAP password")
	}
	service, err := v.dial(ctx)
	if err != nil {
		return unavailable(err)
	}
	defer service.Close()
	stopService := context.AfterFunc(ctx, func() { service.Close() })
	defer stopService()
	if err := service.Bind(v.config.BindDN, v.config.BindPassword); err != nil {
		return unavailable(fmt.Errorf("bind search account: %w", err))
	}
	filter := "(&" + v.config.UserFilter + "(" + v.config.UsernameAttribute + "=" + ldap.EscapeFilter(username) + "))"
	request := ldap.NewSearchRequest(v.config.UsersBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(v.config.OperationTimeout.Seconds()), false, filter, []string{v.config.UsernameAttribute}, nil)
	result, err := service.Search(request)
	if err != nil {
		return unavailable(fmt.Errorf("search person: %w", err))
	}
	// A username without one exact entry still costs one bind, as the
	// sign-in timing entry, so the answer takes as long as a wrong password
	// for a real person: 389 DS refuses a bind to a missing DN in about 1 ms
	// but compares a real entry's hash for about 57 ms, which would tell
	// anyone timing sign-ins which usernames exist. The reconciler keeps that
	// entry with a random password nobody knows; see SignInTimingDN.
	bindDN := ldapreconcile.SignInTimingDN(v.config.UsersBaseDN)
	var lookupErr error
	switch {
	case strings.EqualFold(username, application.SignInTimingUsername):
		// Found or not, it is never an account, even if its bind succeeded.
		lookupErr = errors.New("the sign-in timing entry is not an account")
	case len(result.Entries) != 1:
		lookupErr = fmt.Errorf("search person: got %d entries, want exactly one", len(result.Entries))
	default:
		entry := result.Entries[0]
		values := entry.GetAttributeValues(v.config.UsernameAttribute)
		if len(values) != 1 || values[0] != username {
			lookupErr = errors.New("LDAP username does not exactly match the Grant username")
		} else {
			bindDN = entry.DN
		}
	}

	// Exactly one bind on this connection, whether or not the lookup worked.
	person, err := v.dial(ctx)
	if err != nil {
		return unavailable(err)
	}
	defer person.Close()
	stopPerson := context.AfterFunc(ctx, func() { person.Close() })
	defer stopPerson()
	bindErr := person.Bind(bindDN, password)
	if bindErr != nil && !refused(bindErr) {
		return unavailable(fmt.Errorf("bind person: %w", bindErr))
	}
	if lookupErr != nil {
		return lookupErr
	}
	if bindErr != nil {
		return fmt.Errorf("bind person: %w", bindErr)
	}
	return nil
}

func unavailable(err error) error {
	return fmt.Errorf("%w: %w", accountstate.ErrDirectoryUnavailable, err)
}

// refused reports whether the directory answered a bind with a refusal, such
// as wrong credentials or a locked account, rather than being busy or out of
// reach. Result codes from 200 up are the client library's own.
func refused(err error) bool {
	var answer *ldap.Error
	return errors.As(err, &answer) && answer.ResultCode < 200 &&
		answer.ResultCode != ldap.LDAPResultBusy && answer.ResultCode != ldap.LDAPResultUnavailable
}

// dial opens a bounded connection using the configured transport.
func (v *LDAPPasswordVerifier) dial(ctx context.Context) (*ldap.Conn, error) {
	return ldapreconcile.Dial(ctx, v.config)
}
