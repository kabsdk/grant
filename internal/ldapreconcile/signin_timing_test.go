package ldapreconcile

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"grant/internal/application"
)

const timingName = application.SignInTimingUsername

var timingDN = SignInTimingDN(testConfig().UsersBaseDN)

// observedTimingEntry is the timing entry as an earlier run made it.
func observedTimingEntry() ObservedUser {
	return ObservedUser{DN: timingDN, Username: timingName, ObjectClasses: slices.Clone(signInTimingClasses),
		Attributes: copyAttributes(signInTimingAttributes())}
}

// timingCalls returns the directory calls about the timing entry.
func timingCalls(calls []string) []string {
	var out []string
	for _, call := range calls {
		if strings.HasSuffix(call, " "+timingDN) || strings.Contains(call, " "+timingDN+" ") {
			out = append(out, call)
		}
	}
	return out
}

// unlistedTimingDirectory is a directory whose ldap.user_filter doesn't
// match the timing entry, so only ReadUser finds it.
type unlistedTimingDirectory struct{ *fakeDirectory }

func (d unlistedTimingDirectory) ListUsers(ctx context.Context) ([]ObservedUser, error) {
	users, err := d.fakeDirectory.ListUsers(ctx)
	return slices.DeleteFunc(users, func(user ObservedUser) bool { return equalDN(user.DN, timingDN) }), err
}

func TestSignInTimingDNIsWhereSignInBinds(t *testing.T) {
	if got := SignInTimingDN("ou=people,dc=example"); got != "uid=grant-sign-in-timing,ou=people,dc=example" {
		t.Fatalf("SignInTimingDN = %q", got)
	}
}

func TestSignInTimingEntryIsCreatedWhenMissing(t *testing.T) {
	ctx := context.Background()
	directory := newFakeDirectory()
	desired := aliceOnly(DesiredGroup{Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice"}})
	desired.SignInTiming = &SignInTiming{}

	plan, err := Reconcile(ctx, testConfig(), desired, directory, true)
	if err != nil || len(directory.calls) != 0 || len(plan.Errors) != 0 {
		t.Fatalf("dry run: calls=%v errors=%v err=%v", directory.calls, plan.Errors, err)
	}
	want := "create the sign-in timing entry at " + timingDN + ", in no group and without POSIX attributes, and give it a new random password"
	if !slices.Contains(plan.Planned, want) {
		t.Fatalf("plan lacks %q:\n%s", want, strings.Join(plan.Planned, "\n"))
	}

	result, err := Reconcile(ctx, testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	// It is no user: the counts are alice's alone.
	if result.UsersCreated != 1 || result.DesiredUsers != 1 || result.ObservedUsers != 0 {
		t.Fatalf("counts: %+v", result)
	}
	if got := timingCalls(directory.calls); !slices.Equal(got, []string{"add " + timingDN, "set password " + timingDN}) {
		t.Fatalf("timing entry calls = %q", got)
	}
	entry, exists := directory.users[timingName]
	if !exists || entry.DN != timingDN || !slices.Equal(entry.ObjectClasses, []string{"top", "person", "organizationalPerson", "inetOrgPerson"}) {
		t.Fatalf("timing entry = %+v", entry)
	}
	for _, name := range []string{"mail", "uidnumber", "gidnumber", "homedirectory", "loginshell"} {
		if len(entry.Attributes[name]) != 0 {
			t.Fatalf("the timing entry has %s: %+v", name, entry)
		}
	}
	for _, group := range directory.groups {
		if slices.ContainsFunc(group.Members, func(member string) bool { return equalDN(member, timingDN) }) {
			t.Fatalf("group %s lists the timing entry", group.Name)
		}
	}
	password := directory.passwords[normalizeDN(timingDN)]
	if secret, err := base64.RawURLEncoding.DecodeString(password); err != nil || len(secret) != 32 {
		t.Fatalf("the password is not 32 random bytes in base64url: %d bytes, %v", len(secret), err)
	}
	reported := strings.Join(append(append([]string(nil), plan.Planned...), result.Errors...), "\n")
	if strings.Contains(reported, password) {
		t.Fatal("the password was reported")
	}

	// Once made, it is kept as it is, and not counted as a user.
	directory.calls = nil
	result, err = Reconcile(ctx, testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || len(directory.calls) != 0 || result.ObservedUsers != 1 {
		t.Fatalf("second run: result=%+v calls=%v err=%v", result, directory.calls, err)
	}
}

// Grant deletes every user entry below its bases that it didn't make, but
// never the timing entry, and keeping it is no removal for the removal limit.
func TestSignInTimingEntryIsKeptAndNeverDeleted(t *testing.T) {
	ctx := context.Background()
	for _, listed := range []bool{true, false} {
		fake := newFakeDirectory()
		fake.users["alice"] = observedPerson("alice", 10001)
		fake.users[timingName] = observedTimingEntry()
		fake.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
		var directory Directory = fake
		if !listed {
			directory = unlistedTimingDirectory{fake}
		}
		config := testConfig()
		config.MaxRemovalsPerRun = 0
		plan, err := Reconcile(ctx, config, aliceOnly(), directory, true)
		if err != nil || len(plan.Planned) != 0 || len(plan.Errors) != 0 {
			t.Fatalf("listed=%v: dry run planned=%q errors=%q err=%v", listed, plan.Planned, plan.Errors, err)
		}
		result, err := Reconcile(ctx, config, aliceOnly(), directory, false)
		if err != nil || len(result.Errors) != 0 || result.UsersDeleted != 0 || result.ObservedUsers != 1 || len(fake.calls) != 0 {
			t.Fatalf("listed=%v: result=%+v calls=%v err=%v", listed, result, fake.calls, err)
		}
		if _, kept := fake.users[timingName]; !kept {
			t.Fatalf("listed=%v: the timing entry was deleted", listed)
		}
	}
}

// The directory hashes a password when it is set, so a new one at each start
// brings the entry to the directory's current storage scheme.
func TestSignInTimingPasswordIsNewOncePerProcessStart(t *testing.T) {
	ctx := context.Background()
	directory := newFakeDirectory()
	directory.users["alice"] = observedPerson("alice", 10001)
	directory.users[timingName] = observedTimingEntry()
	directory.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"))
	directory.passwords[normalizeDN(timingDN)] = "set before this start"
	desired := aliceOnly()
	desired.SignInTiming = &SignInTiming{}

	plan, err := Reconcile(ctx, testConfig(), desired, directory, true)
	if err != nil || !slices.Equal(plan.Planned, []string{"give the sign-in timing entry at " + timingDN + " a new random password"}) ||
		len(directory.calls) != 0 {
		t.Fatalf("dry run: planned=%q calls=%v err=%v", plan.Planned, directory.calls, err)
	}
	passwords := map[string]bool{"set before this start": true}
	run := func(stage string, wantSet bool) {
		t.Helper()
		directory.calls = nil
		result, err := Reconcile(ctx, testConfig(), desired, directory, false)
		if err != nil || len(result.Errors) != 0 {
			t.Fatalf("%s: result=%+v err=%v", stage, result, err)
		}
		var want []string
		if wantSet {
			want = []string{"set password " + timingDN}
		}
		if got := timingCalls(directory.calls); !slices.Equal(got, want) {
			t.Fatalf("%s: timing entry calls = %q, want %q", stage, got, want)
		}
		password := directory.passwords[normalizeDN(timingDN)]
		if wantSet && passwords[password] {
			t.Fatalf("%s: the password was set again to an earlier one", stage)
		}
		passwords[password] = true
	}
	// The dry run changed nothing, so the first real run still sets one.
	run("first run after a start", true)
	run("second run", false)
	run("third run", false)
	desired.SignInTiming = &SignInTiming{} // Grant restarted
	run("first run after a restart", true)
	run("second run after the restart", false)
	// A command-line plan can't know what the running Grant did.
	desired.SignInTiming = nil
	run("without a process", false)
}

func TestSignInTimingPasswordIsRetriedUntilSet(t *testing.T) {
	ctx := context.Background()
	fake := newFakeDirectory()
	process := &SignInTiming{}
	desired := aliceOnly()
	desired.SignInTiming = process
	result, err := Reconcile(ctx, testConfig(), desired, &failingPasswordDirectory{fakeDirectory: fake}, false)
	if err != nil || len(result.Errors) != 1 || result.Errors[0] != "give the sign-in timing entry "+timingDN+" a new password: refused" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, created := fake.users[timingName]; !created || process.passwordSet {
		t.Fatalf("created=%v passwordSet=%v", created, process.passwordSet)
	}
	// The entry now exists without a password: the next run sets one.
	fake.calls = nil
	result, err = Reconcile(ctx, testConfig(), desired, fake, false)
	if err != nil || len(result.Errors) != 0 || !slices.Equal(timingCalls(fake.calls), []string{"set password " + timingDN}) {
		t.Fatalf("retry: result=%+v calls=%v err=%v", result, fake.calls, err)
	}

	// So does the next run after somebody deleted the entry, even long after
	// the start, when its new password is refused.
	delete(fake.users, timingName)
	if result, err = Reconcile(ctx, testConfig(), desired, &failingPasswordDirectory{fakeDirectory: fake}, false); err != nil ||
		len(result.Errors) != 1 || !isSignInTimingEntry(fake.users[timingName]) {
		t.Fatalf("recreated: result=%+v err=%v", result, err)
	}
	fake.calls = nil
	if result, err = Reconcile(ctx, testConfig(), desired, fake, false); err != nil || len(result.Errors) != 0 ||
		!slices.Equal(timingCalls(fake.calls), []string{"set password " + timingDN}) {
		t.Fatalf("retry after recreating: result=%+v calls=%v err=%v", result, fake.calls, err)
	}

	// A refused creation sets no password, and is tried again.
	fake = newFakeDirectory()
	fake.failAdd[timingDN] = true
	process = &SignInTiming{}
	desired.SignInTiming = process
	result, err = Reconcile(ctx, testConfig(), desired, fake, false)
	if err != nil || len(result.Errors) != 1 || !strings.HasPrefix(result.Errors[0], "create the sign-in timing entry "+timingDN) ||
		slices.Contains(fake.calls, "set password "+timingDN) {
		t.Fatalf("refused creation: result=%+v calls=%v err=%v", result, fake.calls, err)
	}
	delete(fake.failAdd, timingDN)
	fake.calls = nil
	if result, err = Reconcile(ctx, testConfig(), desired, fake, false); err != nil || len(result.Errors) != 0 ||
		!slices.Equal(timingCalls(fake.calls), []string{"add " + timingDN, "set password " + timingDN}) {
		t.Fatalf("retried creation: result=%+v calls=%v err=%v", result, fake.calls, err)
	}
}

// Another entry at the timing entry's DN is never given its password: one the
// user filter matches is deleted like any entry Grant didn't make, and the
// timing entry replaces it at the next run; one it doesn't match is left.
func TestOtherEntriesAtTheSignInTimingDNAreNeverTakenOver(t *testing.T) {
	ctx := context.Background()
	stranger := observedPerson(timingName, 12345) // a POSIX account somebody made
	locked, mail, device := observedTimingEntry(), observedTimingEntry(), observedTimingEntry()
	locked.Attributes["nsaccountlock"] = []string{"true"} // refused before any password is compared
	mail.Attributes["mail"] = []string{"someone@example.test"}
	device.ObjectClasses = append(device.ObjectClasses, "device")
	for name, entry := range map[string]ObservedUser{"posix": stranger, "locked": locked, "mail": mail, "device": device} {
		fake := newFakeDirectory()
		fake.users[timingName] = entry
		fake.passwords[normalizeDN(timingDN)] = "its owner's password"
		desired := aliceOnly()
		desired.SignInTiming = &SignInTiming{}
		result, err := Reconcile(ctx, testConfig(), desired, fake, false)
		if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "isn't Grant's sign-in timing entry; Grant deletes it") ||
			result.UsersDeleted != 1 || !slices.Equal(timingCalls(fake.calls), []string{"delete " + timingDN}) {
			t.Fatalf("%s: result=%+v calls=%v err=%v", name, result, fake.calls, err)
		}
		fake.calls = nil
		result, err = Reconcile(ctx, testConfig(), desired, fake, false)
		if err != nil || len(result.Errors) != 0 || !slices.Equal(timingCalls(fake.calls), []string{"add " + timingDN, "set password " + timingDN}) {
			t.Fatalf("%s: next run: result=%+v calls=%v err=%v", name, result, fake.calls, err)
		}
	}

	// Below the user filter Grant leaves entries alone, this one too.
	fake := newFakeDirectory()
	fake.users[timingName] = stranger
	fake.passwords[normalizeDN(timingDN)] = "its owner's password"
	desired := aliceOnly()
	desired.SignInTiming = &SignInTiming{}
	result, err := Reconcile(ctx, testConfig(), desired, unlistedTimingDirectory{fake}, false)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "ldap.user_filter doesn't match, so Grant leaves it") ||
		len(timingCalls(fake.calls)) != 0 || fake.passwords[normalizeDN(timingDN)] != "its owner's password" {
		t.Fatalf("unlisted: result=%+v calls=%v err=%v", result, fake.calls, err)
	}
}

// Usernames with the timing entry's name are refused, but a Grant user might
// have it from before. Grant then writes neither into the other: the user gets
// no entry and keeps any it has, and the timing entry is only ever Grant's.
func TestAGrantUserWithTheSignInTimingNameIsRefusedBothWays(t *testing.T) {
	ctx := context.Background()
	reservedUser := person(timingName, 10009)
	desired := aliceOnly(DesiredGroup{Name: "g_team", GIDNumber: 10012, Usernames: []string{"alice", timingName}})
	desired.Users = append(desired.Users, reservedUser)
	desired.SignInTiming = &SignInTiming{}
	reservedError := "Grant user " + timingName + " has the name of Grant's sign-in timing entry"

	// The user's own entry from before stands at the timing entry's DN.
	fake := newFakeDirectory()
	fake.users["alice"] = observedPerson("alice", 10001)
	fake.users[timingName] = observedPerson(timingName, 10009)
	fake.passwords[normalizeDN(timingDN)] = "the user's own password"
	fake.groups["g_iam_user"] = observedGroup("g_iam_user", primaryGID, userDN("alice"), timingDN)
	result, err := Reconcile(ctx, testConfig(), desired, fake, false)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], reservedError) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := timingCalls(fake.calls); len(got) != 0 || fake.passwords[normalizeDN(timingDN)] != "the user's own password" ||
		!slices.Equal(fake.users[timingName].Attributes["uidnumber"], []string{"10009"}) {
		t.Fatalf("the user's entry was changed: calls=%q entry=%+v", got, fake.users[timingName])
	}
	// The user gets no access through Grant meanwhile; everyone else's is
	// managed as usual.
	if members := fake.groups["g_iam_user"].Members; len(members) != 1 || !equalDN(members[0], userDN("alice")) {
		t.Fatalf("g_iam_user members = %v", members)
	}
	if members := fake.groups["g_team"].Members; len(members) != 1 || !equalDN(members[0], userDN("alice")) {
		t.Fatalf("g_team members = %v", members)
	}

	// Without an entry there, the timing entry is created, and never the user's.
	fake = newFakeDirectory()
	desired.SignInTiming = &SignInTiming{}
	result, err = Reconcile(ctx, testConfig(), desired, fake, false)
	if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], reservedError) || result.UsersCreated != 1 {
		t.Fatalf("empty directory: result=%+v err=%v", result, err)
	}
	if entry := fake.users[timingName]; !isSignInTimingEntry(entry) || len(entry.Attributes["uidnumber"]) != 0 {
		t.Fatalf("the user took the timing entry's place: %+v", entry)
	}

	// A retired user of that name has no entry, so nothing stands in the way.
	reservedUser.Status = "retired"
	desired.Users[len(desired.Users)-1] = reservedUser
	desired.Groups = []DesiredGroup{primaryGroup()}
	fake = newFakeDirectory()
	result, err = Reconcile(ctx, testConfig(), desired, fake, false)
	if err != nil || len(result.Errors) != 0 || !isSignInTimingEntry(fake.users[timingName]) {
		t.Fatalf("retired: result=%+v entry=%+v err=%v", result, fake.users[timingName], err)
	}
}
