package ldapreconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

// After a sync, a bind to the sign-in timing entry with a wrong password is
// refused as wrong credentials by a real entry that has a password, the way a
// person's is. A bind to a DN that doesn't exist may give the same result
// code, as OpenLDAP's does, so the test also checks that the entry and its
// password are really there: 389 DS answers a missing DN without comparing
// any password, and much faster.
func TestSignInTimingEntryIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-timing-integration")
	dn := SignInTimingDN(config.UsersBaseDN)
	read := func() *ldap.Entry {
		t.Helper()
		result, err := directory.conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 5, false,
			"(objectClass=*)", []string{"objectClass", "userPassword", "uidNumber", "gidNumber", "mail", "memberOf"}, nil))
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil
		}
		if err != nil || len(result.Entries) != 1 {
			t.Fatalf("read the timing entry: %v", err)
		}
		return result.Entries[0]
	}
	bindCode := func(bindDN, password string) uint16 {
		t.Helper()
		conn, err := Dial(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		err = conn.Bind(bindDN, password)
		if err == nil {
			return ldap.LDAPResultSuccess
		}
		var response *ldap.Error
		if !errors.As(err, &response) {
			t.Fatalf("bind %s: %v", bindDN, err)
		}
		return response.ResultCode
	}
	if read() != nil {
		t.Fatal("the timing entry exists before any sync")
	}

	alice := person("ldap_timing_alice", 30101)
	alice.Email = "timing-alice@example.test"
	desired := DesiredState{Users: []DesiredUser{alice}, Groups: []DesiredGroup{primaryGroup()}, SignInTiming: &SignInTiming{}}
	result, err := Reconcile(ctx, config, desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 {
		t.Fatalf("first run: result=%+v err=%v", result, err)
	}
	entry := read()
	if entry == nil {
		t.Fatal("the sync did not create the timing entry")
	}
	for _, class := range entry.GetAttributeValues("objectClass") {
		if !slices.ContainsFunc(signInTimingClasses, func(want string) bool { return strings.EqualFold(want, class) }) {
			t.Fatalf("the timing entry has objectClass %s", class)
		}
	}
	for _, name := range []string{"uidNumber", "gidNumber", "mail", "memberOf"} {
		if len(entry.GetAttributeValues(name)) != 0 {
			t.Fatalf("the timing entry has %s", name)
		}
	}
	first := entry.GetAttributeValues("userPassword")
	if len(first) != 1 || first[0] == "" {
		t.Fatalf("the timing entry has %d passwords, want one", len(first))
	}
	if code := bindCode(dn, "a wrong password"); code != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("a wrong password for the timing entry got result %d (%s), want %d (Invalid Credentials), not %d (No Such Object)",
			code, ldap.LDAPResultCodeMap[code], ldap.LDAPResultInvalidCredentials, ldap.LDAPResultNoSuchObject)
	}
	// It doesn't count as a user, and later runs of the same process keep it.
	result, err = Reconcile(ctx, config, desired, directory, true)
	if err != nil || len(result.Planned) != 0 || len(result.Errors) != 0 || result.ObservedUsers != 1 {
		t.Fatalf("second run: planned=%q errors=%q observed=%d err=%v", result.Planned, result.Errors, result.ObservedUsers, err)
	}
	if result, err = Reconcile(ctx, config, desired, directory, false); err != nil || len(result.Errors) != 0 ||
		!slices.Equal(read().GetAttributeValues("userPassword"), first) {
		t.Fatalf("a later run changed the password: result=%+v err=%v", result, err)
	}
	// After a restart, the first run gives it a new password, hashed by the
	// directory as it hashes passwords now.
	desired.SignInTiming = &SignInTiming{}
	if result, err = Reconcile(ctx, config, desired, directory, false); err != nil || len(result.Errors) != 0 {
		t.Fatalf("after a restart: result=%+v err=%v", result, err)
	}
	if again := read().GetAttributeValues("userPassword"); len(again) != 1 || again[0] == first[0] {
		t.Fatal("the first run after a restart kept the old password")
	}
	if code := bindCode(dn, "a wrong password"); code != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("after a restart a wrong password got result %d", code)
	}
}

// The sync count lives on the sign-in timing entry, next to its explanation,
// and a later count replaces an earlier one.
func TestSyncCountIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-sync-count-integration")
	if count, err := readSyncCount(ctx, directory, config); err != nil || count != 0 {
		t.Fatalf("a directory without the entry: %d %v", count, err)
	}
	desired := DesiredState{Groups: []DesiredGroup{primaryGroup()}, SignInTiming: &SignInTiming{}}
	if _, err := Reconcile(ctx, config, desired, directory, false); err != nil {
		t.Fatal(err)
	}
	for _, count := range []int64{1, 42} {
		if err := writeSyncCount(ctx, directory, config, count); err != nil {
			t.Fatal(err)
		}
		if got, err := readSyncCount(ctx, directory, config); err != nil || got != count {
			t.Fatalf("wrote %d, read %d: %v", count, got, err)
		}
	}
	values, _, err := directory.ReadDescription(ctx, SignInTimingDN(config.UsersBaseDN))
	explained := slices.ContainsFunc(values, func(value string) bool { return strings.HasPrefix(value, "Made by Grant") })
	if err != nil || len(values) != 2 || !explained {
		t.Fatalf("the entry's description: %q %v", values, err)
	}
	entry, _, err := directory.ReadUser(ctx, SignInTimingDN(config.UsersBaseDN))
	if err != nil || !isSignInTimingEntry(entry) {
		t.Fatalf("the entry is no longer Grant's timing entry: %+v %v", entry, err)
	}
}
