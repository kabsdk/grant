package ldapreconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// fakePasswords keeps passwords by username and logs into the directory's
// call list, so tests can check the order of database and LDAP steps.
type fakePasswords struct {
	directory *fakeDirectory
	kept      map[string]ServicePassword
	written   []string
}

func (p *fakePasswords) MarkUnwritten(_ context.Context, usernames []string) error {
	p.directory.calls = append(p.directory.calls, "mark "+strings.Join(usernames, ","))
	return nil
}

func (p *fakePasswords) ToWrite(_ context.Context, username string) (ServicePassword, error) {
	kept, ok := p.kept[username]
	if !ok {
		return ServicePassword{}, errors.New("no kept password")
	}
	return kept, nil
}

func (p *fakePasswords) Written(_ context.Context, id string) error {
	p.directory.calls = append(p.directory.calls, "written "+id)
	p.written = append(p.written, id)
	return nil
}

const botPassword = "kept-password-that-must-never-be-logged"

func bot() DesiredUser {
	return DesiredUser{Username: "bot", Kind: "service", DisplayName: "Bot", Status: "active", UIDNumber: 10005,
		HomeDirectory: "/nonexistent", LoginShell: "/sbin/nologin", KeptPassword: true, PasswordUnwritten: true}
}

const botDN = "uid=bot,ou=system,dc=example"

func observedBot() ObservedUser {
	want := testConfig().userAttributes(bot(), primaryGID)
	return ObservedUser{DN: botDN, Username: "bot", ObjectClasses: []string{"top", "inetOrgPerson", "posixAccount", "shadowAccount"},
		Attributes: copyAttributes(want)}
}

func passwordSetup(user DesiredUser) (*fakeDirectory, *fakePasswords, DesiredState) {
	directory := newFakeDirectory()
	passwords := &fakePasswords{directory: directory, kept: map[string]ServicePassword{"bot": {ID: "row-1", Password: botPassword}}}
	return directory, passwords, DesiredState{Users: []DesiredUser{user}, Groups: []DesiredGroup{primaryGroup()}, Passwords: passwords}
}

// passwordCalls returns the calls about service-account passwords: the
// sign-in timing entry's are tested in signin_timing_test.go.
func passwordCalls(calls []string) []string {
	var out []string
	for _, call := range calls {
		if strings.HasSuffix(call, " "+SignInTimingDN(testConfig().UsersBaseDN)) {
			continue
		}
		if strings.Contains(call, "password") || strings.HasPrefix(call, "mark") || strings.HasPrefix(call, "written") || strings.HasPrefix(call, "add uid=") {
			out = append(out, call)
		}
	}
	return out
}

func TestNewServiceAccountGetsItsKeptPassword(t *testing.T) {
	directory, _, desired := passwordSetup(bot())
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	// The mark comes first, so a crash after creating the entry still leaves
	// the password to be written; a new entry has no password to check.
	want := []string{"mark bot", "add " + botDN, "set password " + botDN, "written row-1"}
	if got := passwordCalls(directory.calls); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if directory.passwords[normalizeDN(botDN)] != botPassword || result.PasswordsWritten != 1 {
		t.Fatalf("password not written: %+v", result)
	}
}

func TestPasswordWrittenBeforeACrashIsOnlyConfirmed(t *testing.T) {
	directory, passwords, desired := passwordSetup(bot())
	directory.users["bot"] = observedBot()
	directory.passwords[normalizeDN(botDN)] = botPassword
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	want := []string{"check password " + botDN, "written row-1"}
	if got := passwordCalls(directory.calls); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if result.PasswordsWritten != 0 || !slices.Equal(passwords.written, []string{"row-1"}) {
		t.Fatalf("result=%+v written=%v", result, passwords.written)
	}
}

func TestNewPasswordReplacesTheOldOne(t *testing.T) {
	directory, _, desired := passwordSetup(bot())
	directory.users["bot"] = observedBot()
	directory.passwords[normalizeDN(botDN)] = "the old password"
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.PasswordsWritten != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	want := []string{"check password " + botDN, "set password " + botDN, "written row-1"}
	if got := passwordCalls(directory.calls); !slices.Equal(got, want) {
		t.Fatalf("calls = %q, want %q", got, want)
	}
}

func TestPasswordsLDAPHasAreLeftAlone(t *testing.T) {
	user := bot()
	user.PasswordUnwritten = false
	directory, _, desired := passwordSetup(user)
	directory.users["bot"] = observedBot()
	if _, err := Reconcile(context.Background(), testConfig(), desired, directory, false); err != nil {
		t.Fatal(err)
	}
	if got := passwordCalls(directory.calls); len(got) != 0 {
		t.Fatalf("calls = %q", got)
	}
}

func TestNoPasswordForAnEntryThatWasNotCreated(t *testing.T) {
	directory, passwords, desired := passwordSetup(bot())
	directory.failAdd[botDN] = true
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := passwordCalls(directory.calls); !slices.Equal(got, []string{"mark bot", "add " + botDN}) || len(passwords.written) != 0 {
		t.Fatalf("calls = %q", got)
	}
	if len(result.Errors) != 1 || !strings.HasPrefix(result.Errors[0], "create user bot") {
		t.Fatalf("errors = %q", result.Errors)
	}
}

func TestRetiredAccountsGetNoPassword(t *testing.T) {
	user := bot()
	user.Status = "retired"
	directory, _, desired := passwordSetup(user)
	if _, err := Reconcile(context.Background(), testConfig(), desired, directory, false); err != nil {
		t.Fatal(err)
	}
	if got := passwordCalls(directory.calls); len(got) != 0 {
		t.Fatalf("calls = %q", got)
	}
}

func TestPasswordsNeverAppearInPlansOrErrors(t *testing.T) {
	directory, passwords, desired := passwordSetup(bot())
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(result.Planned, "write the password Grant keeps for bot") || len(directory.calls) != 0 {
		t.Fatalf("planned=%q calls=%q", result.Planned, directory.calls)
	}

	// A refused write and a password that can't be read are reported
	// without the password.
	failing := &failingPasswordDirectory{fakeDirectory: directory}
	failing.users["bot"] = observedBot()
	result, err = Reconcile(context.Background(), testConfig(), desired, failing, false)
	if err != nil {
		t.Fatal(err)
	}
	delete(passwords.kept, "bot")
	missing, err := Reconcile(context.Background(), testConfig(), desired, failing, false)
	if err != nil {
		t.Fatal(err)
	}
	errorsText := strings.Join(append(append(result.Errors, missing.Errors...), result.Planned...), "\n")
	if !strings.Contains(errorsText, "write the password of bot: refused") ||
		!strings.Contains(errorsText, "write the password of bot: no kept password") || strings.Contains(errorsText, botPassword) {
		t.Fatalf("errors = %q", errorsText)
	}
}

type failingPasswordDirectory struct{ *fakeDirectory }

func (d *failingPasswordDirectory) SetPassword(context.Context, string, string) error {
	return errors.New("refused")
}

func TestWithoutKeptPasswordsNothingIsWritten(t *testing.T) {
	directory, _, desired := passwordSetup(bot())
	desired.Passwords = nil
	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := passwordCalls(directory.calls); !slices.Equal(got, []string{"add " + botDN}) {
		t.Fatalf("calls = %q", got)
	}
}

// Someone who may create service accounts must not get into an account that
// was already in the directory by giving theirs the same name.
func TestKeptPasswordIsNeverWrittenToAnEntryGrantDidNotCreate(t *testing.T) {
	directory, passwords, desired := passwordSetup(bot())
	legacy := observedBot()
	legacy.Attributes["uidnumber"] = []string{"1000"}
	directory.users["bot"] = legacy
	directory.passwords[normalizeDN(botDN)] = "the legacy account's own password"

	result, err := Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := passwordCalls(directory.calls); len(got) != 0 || len(passwords.written) != 0 {
		t.Fatalf("Grant touched the password of an entry it didn't create: %q", got)
	}
	if _, kept := directory.users["bot"]; kept || result.UsersDeleted != 1 || result.UsersCreated != 0 {
		t.Fatalf("the other entry must go before Grant makes its own: %+v", result)
	}
	if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "an entry for bot that Grant didn't create") {
		t.Fatalf("errors = %q", result.Errors)
	}

	directory.calls = nil
	delete(directory.passwords, normalizeDN(botDN))
	result, err = Reconcile(context.Background(), testConfig(), desired, directory, false)
	if err != nil || len(result.Errors) != 0 || result.UsersCreated != 1 || result.PasswordsWritten != 1 {
		t.Fatalf("second run: result=%+v err=%v", result, err)
	}
	if got := directory.users["bot"].Attributes["uidnumber"]; !slices.Equal(got, []string{"10005"}) {
		t.Fatalf("Grant's own entry has uidNumber %v", got)
	}
}
