package signin

import (
	"errors"
	"testing"

	ldap "github.com/go-ldap/ldap/v3"
)

// A directory that answered and refused is a wrong password or a locked
// account; one that was busy or out of reach says nothing about the
// password.
func TestRefusedTellsAnAnswerFromAnOutage(t *testing.T) {
	for err, want := range map[error]bool{
		ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials")): true,
		ldap.NewError(ldap.LDAPResultUnwillingToPerform, errors.New("account locked")):      true,
		ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")):                              false,
		ldap.NewError(ldap.LDAPResultUnavailable, errors.New("unavailable")):                false,
		ldap.NewError(ldap.ErrorNetwork, errors.New("connection reset")):                    false,
		errors.New("context deadline exceeded"):                                             false,
	} {
		if refused(err) != want {
			t.Errorf("refused(%v) = %v", err, !want)
		}
	}
}
