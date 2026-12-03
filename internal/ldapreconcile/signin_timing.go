package ldapreconcile

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"grant/internal/application"
)

// SignInTimingDN is the entry LDAP sign-in binds as when the typed username
// has no single, exact entry below the people base.
//
// A refused sign-in must not tell anyone whether the username exists, and
// that includes how long the refusal takes. 389 DS answers a bind to a DN
// that doesn't exist without comparing any password: against the production
// 389 DS, a wrong password for an existing entry took a median of about 57 ms
// and a bind to a missing DN about 1 ms, so the response time alone told an
// attacker on the internet which usernames exist. The reconciler therefore
// keeps a real entry at this DN, with a random password that nobody knows,
// and a refused bind to it costs the directory the same hash comparison as a
// refused bind as a person. It lives in the people subtree itself, so the
// same password policy, and with it the same storage scheme, applies to it
// as to people.
//
// The RDN is always uid, whatever ldap.username_attribute says, so the DN
// depends only on the people base and sign-in and the reconciler agree on it.
func SignInTimingDN(usersBaseDN string) string {
	return "uid=" + application.SignInTimingUsername + "," + usersBaseDN
}

// signInTimingClasses are the standard classes that allow userPassword,
// accepted by OpenLDAP's and 389 DS's schemas. The entry is deliberately not
// a posixAccount or shadowAccount and is in no group, and it has no mail: SSSD
// and Authelia, whose filters need posixAccount and group membership, never
// see it, and nothing can sign in as it.
var signInTimingClasses = []string{"top", "person", "organizationalPerson", "inetOrgPerson"}

// signInTimingShape is what an existing timing entry may have. passwordObject
// is 389 DS's class for password-policy state, such as history and failed
// binds; it makes no entry an account.
var signInTimingShape = struct{ classes, attributes []string }{
	classes:    append(slices.Clone(signInTimingClasses), "passwordObject"),
	attributes: []string{"uid", "cn", "sn", "description"},
}

// signInTimingAttributes are the timing entry's attributes besides its
// password, which only SetPassword writes.
func signInTimingAttributes() map[string][]string {
	name := application.SignInTimingUsername
	return map[string][]string{"uid": {name}, "cn": {name}, "sn": {name}, "description": {
		"Made by Grant. A sign-in with an unknown username checks its password against this entry, " +
			"so it takes as long as one with a known username. Nobody knows its random password; it is not an account."}}
}

// SignInTiming carries from one run to the next whether this Grant process
// has given the sign-in timing entry a password. The runner keeps one for as
// long as the process runs, so the first run after every start gives the
// entry a new random password, and later runs leave it alone. The directory
// hashes a password when it is set, so this is how the entry's hash follows a
// change of the directory's storage scheme or its cost.
//
// The zero value has given no password yet. Only a run that applies changes
// updates it, and one run at a time may use it.
type SignInTiming struct{ passwordSet bool }

// signInTimingPlan is what one run does to the sign-in timing entry.
type signInTimingPlan struct {
	dn       string
	create   bool
	password bool // give it a new random password
}

// planSignInTiming decides what happens to the entry at dn, given what was
// read there. listed is set when ListUsers found it too, and reserved when a
// Grant user has the entry's name. It returns a problem to report, if any.
//
// Only an entry shaped like the one Grant makes ever gets the random password,
// so Grant never takes over somebody else's account by its name. Any other
// entry is not deleted here: one the user filter matches is deleted with the
// other user entries Grant didn't make, and one it doesn't match is left
// alone, as Grant leaves every entry that is neither a user nor a group.
func planSignInTiming(dn string, current ObservedUser, exists, listed, reserved bool, state *SignInTiming) (signInTimingPlan, string) {
	plan := signInTimingPlan{dn: dn}
	switch {
	case !exists:
		// A new entry has no password at all, and a bind to it would be
		// refused as quickly as one to a missing DN.
		plan.create, plan.password = true, true
	case !isSignInTimingEntry(current):
		switch {
		case reserved:
			// It may be the Grant user's own entry: reported with that user.
		case listed:
			return plan, fmt.Sprintf("LDAP has an entry at %s that isn't Grant's sign-in timing entry; "+
				"Grant deletes it and creates its own at the next sync", dn)
		default:
			return plan, fmt.Sprintf("LDAP has an entry at %s that isn't Grant's sign-in timing entry and that "+
				"ldap.user_filter doesn't match, so Grant leaves it; delete it, and Grant creates its own at the next sync", dn)
		}
	case state != nil && !state.passwordSet:
		plan.password = true
	}
	return plan, ""
}

// isSignInTimingEntry reports whether entry is shaped like the sign-in timing
// entry: only person classes, and none of the attributes, such as mail, the
// POSIX ones or an account lock, that would make it an account elsewhere or
// refuse a bind before the password is compared.
func isSignInTimingEntry(entry ObservedUser) bool {
	for _, class := range entry.ObjectClasses {
		if !slices.ContainsFunc(signInTimingShape.classes, func(allowed string) bool { return strings.EqualFold(allowed, class) }) {
			return false
		}
	}
	for name, values := range entry.Attributes {
		if len(values) > 0 && !slices.Contains(signInTimingShape.attributes, strings.ToLower(name)) {
			return false
		}
	}
	return true
}

// applySignInTiming carries out plan and returns a problem to report, if any.
// The password is made here and goes only to the directory: it is never
// stored, logged, reported or returned, so nobody can ever bind as the entry.
func applySignInTiming(ctx context.Context, directory Directory, plan signInTimingPlan, state *SignInTiming) string {
	if plan.create {
		if err := directory.AddEntry(ctx, plan.dn, slices.Clone(signInTimingClasses), signInTimingAttributes()); err != nil {
			return fmt.Sprintf("create the sign-in timing entry %s: %v", plan.dn, err)
		}
	}
	if !plan.password {
		return ""
	}
	password, err := newSignInTimingPassword()
	if err == nil {
		err = directory.SetPassword(ctx, plan.dn, password)
	}
	if err != nil {
		// The entry may now have no password, so try again at the next run.
		if state != nil {
			state.passwordSet = false
		}
		return fmt.Sprintf("give the sign-in timing entry %s a new password: %v", plan.dn, err)
	}
	if state != nil {
		state.passwordSet = true
	}
	return ""
}

// newSignInTimingPassword returns 32 random bytes in unpadded base64url: as
// strong as a password can usefully be, and plain ASCII for any directory.
func newSignInTimingPassword() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func (p signInTimingPlan) describe() []string {
	switch {
	case p.create:
		return []string{fmt.Sprintf("create the sign-in timing entry at %s, in no group and without POSIX attributes, "+
			"and give it a new random password", p.dn)}
	case p.password:
		return []string{fmt.Sprintf("give the sign-in timing entry at %s a new random password", p.dn)}
	}
	return nil
}
