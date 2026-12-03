package ldapreconcile

import (
	"errors"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"
)

func TestPersonPasswordRejectionRequiresARecognizedServerResponse(t *testing.T) {
	packet := ber.NewSequence("synthetic LDAP result")
	for _, test := range []struct {
		name     string
		err      error
		definite bool
	}{
		{"policy", &ldap.Error{ResultCode: ldap.LDAPResultConstraintViolation, Packet: packet, Err: errors.New("policy")}, true},
		{"acl", &ldap.Error{ResultCode: ldap.LDAPResultInsufficientAccessRights, Packet: packet, Err: errors.New("acl")}, true},
		{"local_constraint_error", &ldap.Error{ResultCode: ldap.LDAPResultConstraintViolation, Err: errors.New("local")}, false},
		{"transport", &ldap.Error{ResultCode: ldap.ErrorNetwork, Err: errors.New("connection lost")}, false},
		{"unexpected_packet", &ldap.Error{ResultCode: ldap.ErrorUnexpectedResponse, Packet: packet, Err: errors.New("unexpected")}, false},
		{"unknown_server_result", &ldap.Error{ResultCode: ldap.LDAPResultOther, Packet: packet, Err: errors.New("other")}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := definitivePasswordRejection(test.err); got != test.definite {
				t.Fatalf("definite=%v want %v", got, test.definite)
			}
		})
	}
}
