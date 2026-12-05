package application_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/testenv"
)

const recoveryPassword = "a recovery password for sign-in limits"

// lockedOut reports whether err refused a sign-in because the name is locked,
// which tells the person when to try again.
func lockedOut(err error) bool {
	var refusal *application.AppError
	return errors.As(err, &refusal) && refusal.Kind == application.KindRateLimited && refusal.Field == "username"
}

// refused reports a wrong password or a locked name.
func refused(err error) bool {
	return application.IsKind(err, application.KindUnauthorized) || lockedOut(err)
}

func recoveryFixture(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(context.Background(), recoveryPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	return f
}

// Attempts at one name run one at a time, so a burst can't race past its
// lock, and a burst from one address is held to the address's 20 attempts:
// of those, five are looked at before the name locks.
func TestSimultaneousGuessesGetFiveAttempts(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	var wait sync.WaitGroup
	var limited atomic.Int32
	for range 30 {
		wait.Go(func() {
			_, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "a wrong guess", Address: "198.51.100.7"})
			switch {
			case refused(err):
			case application.IsKind(err, application.KindRateLimited):
				limited.Add(1)
			default:
				t.Errorf("wrong guess: %v", err)
			}
		})
	}
	wait.Wait()
	var attempts int
	var locked bool
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts,locked_until>clock_timestamp() FROM login_throttles WHERE locked_until IS NOT NULL`).Scan(&attempts, &locked); err != nil ||
		attempts != 5 || !locked || limited.Load() != 10 {
		t.Fatalf("30 guesses at once: %d were looked at, locked=%t, %d over the address's limit: %v", attempts, locked, limited.Load(), err)
	}
	if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: recoveryPassword, Address: "198.51.100.7"}); err == nil {
		t.Fatal("the right password from a locked-out address")
	}
}

// One address can't try passwords against many names: after 20 attempts in
// 15 minutes it is refused before any password is looked at. Other
// addresses aren't held back.
func TestOneAddressCannotTryManyNames(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	verifier := &recordingLDAPPasswordVerifier{passwords: map[string]string{"alice": "alice's password"}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, verifier, nil); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	for index := range 20 {
		_, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: fmt.Sprintf("guess_%d", index), Password: "a wrong guess", Address: "198.51.100.7"})
		if !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("guess %d: %v", index+1, err)
		}
	}
	_, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "alice's password", Address: "198.51.100.7"})
	if !application.IsKind(err, application.KindRateLimited) || len(verifier.calls) != 20 {
		t.Fatalf("the 21st attempt from one address: %v, %d directory checks", err, len(verifier.calls))
	}
	if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "alice's password", Address: "192.0.2.10"}); err != nil {
		t.Fatalf("alice from her own address: %v", err)
	}
}

// Wrong guesses lock a name for everyone else, but not for a browser its
// person signed in with before; that browser's own wrong passwords count
// against it, and after five it is a stranger too. Failures stay counted
// when the person signs in.
func TestAKnownBrowserIsNotLockedOut(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"alice": "alice's password"}, nil); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	alice := application.PasswordAttempt{Username: "alice", Password: "alice's password", Address: "192.0.2.10"}
	first, err := f.app.SignIn(ctx, alice)
	if err != nil || first.KnownBrowser == "" {
		t.Fatalf("first sign-in: %v, browser %q", err, first.KnownBrowser)
	}
	for index := range 5 {
		_, _ = f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "a wrong guess", Address: fmt.Sprintf("198.51.100.%d", index+1)})
	}
	if _, err := f.app.SignIn(ctx, alice); !lockedOut(err) {
		t.Fatalf("a new browser while alice is locked: %v", err)
	}
	alice.KnownBrowser = first.KnownBrowser
	again, err := f.app.SignIn(ctx, alice)
	if err != nil || again.KnownBrowser != first.KnownBrowser {
		t.Fatalf("alice's own browser while she is locked: %v, browser kept %t", err, again.KnownBrowser == first.KnownBrowser)
	}
	var failures int
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts FROM login_throttles WHERE locked_until IS NOT NULL`).Scan(&failures); err != nil || failures != 5 {
		t.Fatalf("failures after alice signed in: %d, %v", failures, err)
	}
	for range 5 {
		_, _ = f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "a wrong guess", Address: "192.0.2.10", KnownBrowser: first.KnownBrowser})
	}
	alice.Password = "alice's password"
	if _, err := f.app.SignIn(ctx, alice); !lockedOut(err) {
		t.Fatalf("a known browser after five wrong passwords: %v", err)
	}
}

// unreachableVerifier is a directory that can't be reached.
type unreachableVerifier struct{}

func (unreachableVerifier) VerifyPassword(context.Context, string, string) error {
	return fmt.Errorf("%w: dial tcp: connection refused", accountstate.ErrDirectoryUnavailable)
}

// A directory that can't be reached says nothing about the password: the
// sign-in is unavailable, and nothing is counted.
func TestAnUnreachableDirectoryIsNotAWrongPassword(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, unreachableVerifier{}, nil); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	for range 8 {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "alice's password"}); !application.IsKind(err, application.KindUnavailable) {
			t.Fatalf("sign-in with the directory away: %v", err)
		}
	}
	var counted int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM login_throttles`).Scan(&counted); err != nil || counted != 0 {
		t.Fatalf("%d names counted while the directory was away: %v", counted, err)
	}
}

// The recovery form exists for the moment everything else is broken, so
// nobody else's wrong guesses may keep the administrator out of it.
func TestOthersCannotLockTheAdministratorOut(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{}, nil); err != nil {
		t.Fatal(err)
	}
	// The ordinary sign-in form never looks at the administrator's password,
	// so using the name there counts for nothing.
	for range 10 {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "a wrong guess"}); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("administrator on the ordinary form: %v", err)
		}
	}
	// Guesses at the recovery form count for the address they come from.
	for range 10 {
		if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "a wrong guess", Address: "198.51.100.7"}); !refused(err) {
			t.Fatalf("wrong guess: %v", err)
		}
	}
	if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: recoveryPassword, Address: "198.51.100.7"}); !lockedOut(err) {
		t.Fatalf("the guessing address is not locked: %v", err)
	}
	// 2001:db8::/64 is one visitor however many addresses it uses.
	for last := range 6 {
		_, _ = f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "a wrong guess", Address: fmt.Sprintf("2001:db8::%x", last+1)})
	}
	if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: recoveryPassword, Address: "2001:db8::ffff"}); !lockedOut(err) {
		t.Fatalf("a /64 got a fresh count per address: %v", err)
	}
	// The fixture has no sync to report on; the count comes first anyway.
	before, _ := f.app.Monitoring(ctx)
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: recoveryPassword, Address: "192.0.2.10"})
	if err != nil || session.Token == "" {
		t.Fatalf("the administrator, from their own address: %v", err)
	}
	after, _ := f.app.Monitoring(ctx)
	if after.BreakGlassSignIns != before.BreakGlassSignIns+1 {
		t.Fatalf("break-glass sign-ins went from %d to %d", before.BreakGlassSignIns, after.BreakGlassSignIns)
	}
}

// barrierVerifier refuses every password, but only once all the sign-ins it
// expects are waiting in the directory step together.
type barrierVerifier struct {
	arrived chan struct{}
	release chan struct{}
}

func (v barrierVerifier) VerifyPassword(ctx context.Context, _, _ string) error {
	v.arrived <- struct{}{}
	select {
	case <-v.release:
	case <-ctx.Done():
	}
	return errors.New("LDAP bind refused")
}

// A sign-in holds one pooled connection while the directory checks the
// password. When it then took a second connection to record the outcome, as
// many sign-ins as the pool has connections waited for each other forever,
// and management, the API and LDAP sync hung with them.
func TestSimultaneousSignInsDoNotUseUpThePool(t *testing.T) {
	testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	f := setup(t)
	const connections = 4
	app, err := application.NewWithCapacity(context.Background(), testDatabaseURL, change.NoopRecorder{}, connections)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	for index := range connections {
		f.user(fmt.Sprintf("signin_%d", index))
	}
	verifier := barrierVerifier{arrived: make(chan struct{}, connections), release: make(chan struct{})}
	if err := app.ConfigureSignIn(context.Background(), application.SignInLDAP, verifier, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	results := make(chan error, connections)
	for index := range connections {
		go func() {
			_, err := app.SignIn(ctx, application.PasswordAttempt{Username: fmt.Sprintf("signin_%d", index), Password: "a wrong password"})
			results <- err
		}()
	}
	// Every sign-in now holds its connection: the pool is empty.
	for range connections {
		select {
		case <-verifier.arrived:
		case <-ctx.Done():
			t.Fatal("the sign-ins did not all reach the directory step")
		}
	}
	close(verifier.release)
	for range connections {
		select {
		case err := <-results:
			if !application.IsKind(err, application.KindUnauthorized) {
				t.Fatalf("a sign-in with a wrong password: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("simultaneous sign-ins are waiting for each other's database connections")
		}
	}
	if err := app.Ready(ctx); err != nil {
		t.Fatalf("management after the sign-ins: %v", err)
	}
}
