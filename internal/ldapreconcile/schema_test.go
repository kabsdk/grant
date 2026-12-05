package ldapreconcile

import (
	"strings"
	"testing"
)

var testAttributeTypes = []string{
	"( 2.5.4.0 NAME 'objectClass' EQUALITY objectIdentifierMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 )",
	"( 2.5.4.41 NAME 'name' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )",
	"( 2.5.4.3 NAME ( 'cn' 'commonName' ) DESC 'RFC4519: common name(s) for which the entity is known by' SUP name )",
	"( 2.5.4.4 NAME ( 'sn' 'surname' ) SUP name )",
	"( 2.5.4.13 NAME 'description' SUP name )",
	"( 2.5.4.31 NAME 'member' SUP distinguishedName )",
	"( 2.5.4.35 NAME 'userPassword' EQUALITY octetStringMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.40{128} )",
	"( 0.9.2342.19200300.100.1.1 NAME ( 'uid' 'userid' ) SUP name )",
	"( 0.9.2342.19200300.100.1.3 NAME ( 'mail' 'rfc822Mailbox' ) SYNTAX 1.3.6.1.4.1.1466.115.121.1.26{256} )",
	"( 2.16.840.1.113730.3.1.241 NAME 'displayName' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.0 NAME 'uidNumber' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.1 NAME 'gidNumber' EQUALITY integerMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.27 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.2 NAME 'gecos' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.3 NAME 'homeDirectory' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.4 NAME 'loginShell' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )",
	"( 1.3.6.1.1.1.1.12 NAME 'memberUid' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 )",
	"( 1.3.6.1.1.1.1.19 NAME 'ipHostNumber' SYNTAX 1.3.6.1.4.1.1466.115.121.1.26{128} )",
}

// OpenLDAP's core schema, and 389 DS's way of writing groupOfNames, with
// member optional and an X-ORIGIN.
var testObjectClasses = []string{
	"( 2.5.6.0 NAME 'top' DESC 'top of the superclass chain' ABSTRACT MUST objectClass )",
	"( 2.5.6.6 NAME 'person' DESC 'RFC2256: a person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ description ) )",
	"( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ x121Address ) )",
	"( 2.16.840.1.113730.3.2.2 NAME 'inetOrgPerson' SUP organizationalPerson STRUCTURAL MAY ( displayName $ mail $ uid ) )",
	"( 2.5.6.9 NAME 'groupOfNames' DESC 'Standard LDAP objectclass' SUP top STRUCTURAL MUST cn MAY ( businessCategory $ description $ member $ o $ ou $ owner $ seeAlso ) X-ORIGIN 'RFC 4519' )",
	"( 1.3.6.1.1.1.2.0 NAME 'posixAccount' DESC 'Abstraction of an account with POSIX attributes' SUP top AUXILIARY MUST ( cn $ uid $ uidNumber $ gidNumber $ homeDirectory ) MAY ( userPassword $ loginShell $ gecos $ description ) )",
	"( 1.3.6.1.1.1.2.1 NAME 'shadowAccount' SUP top AUXILIARY MUST uid MAY ( userPassword $ description ) )",
	"( 1.3.6.1.1.1.2.6 NAME 'ipHost' SUP top AUXILIARY MUST ( cn $ ipHostNumber ) MAY description )",
}

const (
	rfc2307PosixGroup    = "( 1.3.6.1.1.1.2.2 NAME 'posixGroup' DESC 'Abstraction of a group of accounts' SUP top STRUCTURAL MUST ( cn $ gidNumber ) MAY ( userPassword $ memberUid $ description ) )"
	rfc2307bisPosixGroup = "( 1.3.6.1.1.1.2.2 NAME 'posixGroup' DESC 'Abstraction of a group of accounts' SUP top AUXILIARY MUST gidNumber MAY ( cn $ userPassword $ memberUid $ description ) )"
)

func TestSchemaCheck(t *testing.T) {
	schema := func(posixGroup string) directorySchema {
		return parseSchema(testAttributeTypes, append(append([]string(nil), testObjectClasses...), posixGroup))
	}
	if err := schema(rfc2307bisPosixGroup).check(DefaultConfig()); err != nil {
		t.Fatal("rfc2307bis:", err)
	}
	if err := schema(rfc2307PosixGroup).check(DefaultConfig()); err == nil ||
		!strings.Contains(err.Error(), "posixGroup is STRUCTURAL (RFC 2307), so a group entry can't also be groupOfNames") {
		t.Fatal("RFC 2307:", err)
	}
	for _, c := range []struct {
		users, groups []string
		want          string
	}{
		{[]string{"top", "person", "posixAccount"}, nil, "ldap.user_object_classes doesn't allow mail, which Grant writes on user entries"},
		{[]string{"top", "inetOrgPerson", "posixAccount", "nisAccount"}, nil, "the directory has no object class nisAccount"},
		{[]string{"top", "inetOrgPerson", "posixAccount", "ipHost"}, nil, "ipHost needs ipHostNumber, which Grant doesn't write"},
		{[]string{"inetOrgPerson", "groupOfNames", "posixAccount"}, nil, "two unrelated STRUCTURAL classes, inetOrgPerson and groupOfNames"},
		{nil, []string{"top", "groupOfNames"}, "ldap.group_object_classes doesn't allow gidNumber"},
		// organizationalPerson is above inetOrgPerson, so they can share.
		{[]string{"top", "organizationalPerson", "inetOrgPerson", "posixAccount"}, nil, ""},
	} {
		config := DefaultConfig()
		if c.users != nil {
			config.UserObjectClasses = c.users
		}
		if c.groups != nil {
			config.GroupObjectClasses = c.groups
		}
		err := schema(rfc2307bisPosixGroup).check(config)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("users=%v groups=%v: %v, want %q", c.users, c.groups, err, c.want)
		}
	}
}
