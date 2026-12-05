package accounts

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
)

const correctPassword = "  é 🔑 � correct  "

func (f accountFixture) signIn(t *testing.T, username, password string, browser p.Secret) (*p.AccountCredential, error) {
	t.Helper()
	pre := f.preauth(t)
	return f.service.LoginLDAP(context.Background(), pre.Token, p.LDAPSignIn{Username: p.Username(username), Password: p.Password(password),
		KnownBrowser: browser, BrowserContext: f.browser(pre.CSRFToken)})
}

func (f accountFixture) throttle(t *testing.T, username string) (failures int, lockedFor time.Duration) {
	t.Helper()
	var seconds float64
	err := f.pool.QueryRow(context.Background(), `SELECT failed_attempts,COALESCE(EXTRACT(EPOCH FROM locked_until-clock_timestamp()),0)
	 FROM login_throttles WHERE identifier_hash=$1`, throttleKey(username)).Scan(&failures, &seconds)
	if err != nil {
		t.Fatal(err)
	}
	return failures, time.Duration(seconds * float64(time.Second))
}

func (f accountFixture) unlock(t *testing.T) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), `UPDATE login_throttles SET locked_until=clock_timestamp()-interval '1 second'`); err != nil {
		t.Fatal(err)
	}
}

func TestLockFor(t *testing.T) {
	for failures, want := range map[int]time.Duration{1: 0, lockFreeFailures: 0, lockFreeFailures + 1: time.Minute,
		lockFreeFailures + 2: 2 * time.Minute, lockFreeFailures + 3: 4 * time.Minute, lockFreeFailures + 6: 32 * time.Minute,
		lockFreeFailures + 7: time.Hour, lockFreeFailures + 50: time.Hour} {
		if got := lockFor(failures); got != want {
			t.Errorf("lockFor(%d) = %v, want %v", failures, got, want)
		}
	}
}

// Each failure past the free ones locks the name twice as long as the last,
// a locked name is refused without asking LDAP, and signing in doesn't
// forget the failures.
func TestPortalLockGrowsAndOutlastsSignIn(t *testing.T) {
	f := accountSetup(t, nil)
	for range lockFreeFailures {
		_, err := f.signIn(t, "profile_person", "wrong", "")
		code(t, err, "authentication_failed")
	}
	if _, locked := f.throttle(t, "profile_person"); locked > 0 {
		t.Fatal("locked within the free failures")
	}
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		if i > 0 {
			f.unlock(t)
		}
		_, err := f.signIn(t, "profile_person", "wrong", "")
		code(t, err, "authentication_failed")
		if _, locked := f.throttle(t, "profile_person"); locked < want-5*time.Second || locked > want {
			t.Fatalf("failure %d locked for %v, want %v", lockFreeFailures+i+1, locked, want)
		}
		_, err = f.signIn(t, "profile_person", correctPassword, "")
		code(t, err, "temporarily_locked")
	}
	f.unlock(t)
	if _, err := f.signIn(t, "profile_person", correctPassword, ""); err != nil {
		t.Fatal(err)
	}
	if failures, _ := f.throttle(t, "profile_person"); failures != lockFreeFailures+3 {
		t.Fatalf("signing in left %d failures, want %d", failures, lockFreeFailures+3)
	}
}

// A name that doesn't exist locks exactly like a real one, so "locked"
// tells nobody which names exist.
func TestUnknownNamesLockLikeRealOnes(t *testing.T) {
	f := accountSetup(t, nil)
	for range lockFreeFailures + 1 {
		_, err := f.signIn(t, "nobody_here", "wrong", "")
		code(t, err, "authentication_failed")
	}
	_, err := f.signIn(t, "nobody_here", correctPassword, "")
	code(t, err, "temporarily_locked")
}

// Attempts already in flight can't all reach LDAP before the lock: they run
// one at a time per name, and the failure is counted before the next begins.
func TestConcurrentGuessesCantPassTheLock(t *testing.T) {
	var checks atomic.Int32
	f := accountSetup(t, verifyFunc(func(context.Context, string, string) error {
		checks.Add(1)
		time.Sleep(20 * time.Millisecond)
		return errors.New("bind rejected")
	}))
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO login_throttles(identifier_hash,failed_attempts,last_failed_at)
	 VALUES($1,$2,clock_timestamp())`, throttleKey("profile_person"), lockFreeFailures); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		pre := f.preauth(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = f.service.LoginLDAP(context.Background(), pre.Token, p.LDAPSignIn{Username: "profile_person", Password: "wrong",
				BrowserContext: f.browser(pre.CSRFToken)})
		}()
	}
	wg.Wait()
	if n := checks.Load(); n != 1 {
		t.Fatalf("%d guesses reached LDAP past the lock, want 1", n)
	}
}

// A browser that signed in before may still try the password while others'
// guessing has the account locked; its own wrong passwords count against it,
// not the account, until it is forgotten.
func TestKnownBrowserSignsInWhileLocked(t *testing.T) {
	f := accountSetup(t, nil)
	first, err := f.signIn(t, "profile_person", correctPassword, "")
	if err != nil || !p.ValidSecret(string(first.KnownBrowser)) {
		t.Fatalf("no known-browser token after signing in: %v", err)
	}
	again, err := f.signIn(t, "profile_person", correctPassword, first.KnownBrowser)
	if err != nil || again.KnownBrowser != first.KnownBrowser {
		t.Fatalf("the browser's token changed: %v", err)
	}
	for range lockFreeFailures + 1 {
		_, err := f.signIn(t, "profile_person", "wrong", "")
		code(t, err, "authentication_failed")
	}
	_, err = f.signIn(t, "profile_person", correctPassword, "")
	code(t, err, "temporarily_locked")
	raw := make([]byte, 32)
	rand.Read(raw)
	_, err = f.signIn(t, "profile_person", correctPassword, p.Secret(base64.RawURLEncoding.EncodeToString(raw)))
	code(t, err, "temporarily_locked")
	if _, err = f.signIn(t, "profile_person", correctPassword, first.KnownBrowser); err != nil {
		t.Fatalf("the person's own browser was kept out: %v", err)
	}
	before, _ := f.throttle(t, "profile_person")
	for range knownBrowserFailures {
		_, err := f.signIn(t, "profile_person", "wrong", first.KnownBrowser)
		code(t, err, "authentication_failed")
	}
	if after, _ := f.throttle(t, "profile_person"); after != before {
		t.Fatalf("the known browser's failures counted against the account: %d -> %d", before, after)
	}
	_, err = f.signIn(t, "profile_person", correctPassword, first.KnownBrowser)
	code(t, err, "temporarily_locked")
	var left int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_known_browsers`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("a forgotten browser is still stored: %d", left)
	}
}

// A directory that doesn't answer says so, counts nothing against the
// name, and needs nothing from the person but waiting.
func TestSignInSaysTheDirectoryIsUnreachable(t *testing.T) {
	f := accountSetup(t, verifyFunc(func(context.Context, string, string) error {
		return fmt.Errorf("dial: %w", accountstate.ErrDirectoryUnavailable)
	}))
	_, err := f.signIn(t, "profile_person", correctPassword, "")
	code(t, err, "directory_unavailable")
	var failures int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_throttles WHERE identifier_hash=$1`, throttleKey("profile_person")).Scan(&failures); err != nil || failures != 0 {
		t.Fatal("an unreachable directory counted a failure:", failures, err)
	}
}
