package application_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/testenv"
)

const recoveryPassword = "a recovery password for sign-in limits"

func recoveryFixture(t *testing.T) *fixture {
	t.Helper()
	f := setup(t)
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(context.Background(), recoveryPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	return f
}

// Checking the lock, verifying, and counting afterwards let every guess sent
// at the same moment through. Each attempt is now counted before its password
// is looked at, so a burst gets five and no more.
func TestSimultaneousGuessesGetFiveAttempts(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	var wait sync.WaitGroup
	for range 30 {
		wait.Go(func() {
			if _, err := f.app.LoginBreakGlassFrom(ctx, "198.51.100.7", application.BreakGlassUsername, "a wrong guess"); !application.IsKind(err, application.KindUnauthorized) {
				t.Errorf("wrong guess: %v", err)
			}
		})
	}
	wait.Wait()
	var attempts int
	var locked bool
	if err := f.pool.QueryRow(ctx, `SELECT failed_attempts,locked_until>clock_timestamp() FROM login_throttles`).Scan(&attempts, &locked); err != nil || attempts != 5 || !locked {
		t.Fatalf("30 guesses at once: %d were looked at, locked=%t: %v", attempts, locked, err)
	}
	if _, err := f.app.LoginBreakGlassFrom(ctx, "198.51.100.7", application.BreakGlassUsername, recoveryPassword); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("the right password from a locked-out address: %v", err)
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
		if _, err := f.app.LoginPassword(ctx, application.BreakGlassUsername, "a wrong guess"); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("administrator on the ordinary form: %v", err)
		}
	}
	// Guesses at the recovery form count for the address they come from.
	for range 10 {
		if _, err := f.app.LoginBreakGlassFrom(ctx, "198.51.100.7", application.BreakGlassUsername, "a wrong guess"); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("wrong guess: %v", err)
		}
	}
	if _, err := f.app.LoginBreakGlassFrom(ctx, "198.51.100.7", application.BreakGlassUsername, recoveryPassword); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("the guessing address is not locked: %v", err)
	}
	// 2001:db8::/64 is one visitor however many addresses it uses.
	for last := range 6 {
		_, _ = f.app.LoginBreakGlassFrom(ctx, fmt.Sprintf("2001:db8::%x", last+1), application.BreakGlassUsername, "a wrong guess")
	}
	if _, err := f.app.LoginBreakGlassFrom(ctx, "2001:db8::ffff", application.BreakGlassUsername, recoveryPassword); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("a /64 got a fresh count per address: %v", err)
	}
	session, err := f.app.LoginBreakGlassFrom(ctx, "192.0.2.10", application.BreakGlassUsername, recoveryPassword)
	if err != nil || session.Token == "" {
		t.Fatalf("the administrator, from their own address: %v", err)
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
			_, err := app.LoginLDAP(ctx, fmt.Sprintf("signin_%d", index), "a wrong password")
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
