package ldapreconcile

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/personpassword"
)

// Requires the dedicated disposable 389 DS runner. It never accepts production
// environment names or tests the production directory/relay.
func TestNativePersonPassword389DS(t *testing.T) {
	if os.Getenv("GRANT_NATIVE_PASSWORD_FIXTURE") != "disposable" {
		t.Skip("run test/account-password.sh")
	}
	directory := DefaultConfig()
	directory.URL, directory.CAFile = os.Getenv("GRANT_NATIVE_TEST_LDAP_URL"), os.Getenv("GRANT_NATIVE_TEST_CA")
	directory.BindDN, directory.BindPassword = "uid=grant,ou=system,dc=account-spike,dc=test", "fixture grant cedar bridge 46"
	directory.UsersBaseDN, directory.ServiceAccountsBaseDN = "ou=people,dc=account-spike,dc=test", "ou=services,dc=account-spike,dc=test"
	config, err := NewNativePersonConfig(directory, os.Getenv("GRANT_NATIVE_TEST_POLICY_DN"))
	if err != nil {
		t.Fatal(err)
	}
	// Grant's one ordinary account projects the policy and writes passwords;
	// 389 DS must still enforce history and expiry on its writes. Grant checks
	// length and characters itself before writing.
	w := NewNativePersonPasswordWriter(config)
	p := personpassword.Policy{Revision: 2, MinimumLength: personpassword.MinimumLength, MaximumLength: 64, MaximumBytes: 256, HistoryCount: 3, DenylistRevision: personpassword.DenylistRevision}
	ctx := context.Background()
	if err := w.ProjectPolicy(ctx, p); err != nil {
		if conn, connectErr := w.observer(ctx); connectErr == nil {
			defer conn.Close()
			attrs := []string{}
			for name := range personPolicyAttributes(p) {
				attrs = append(attrs, name)
			}
			if e, _ := personEntry(conn, w.config.PolicyDN, attrs); e != nil {
				for name, value := range personPolicyAttributes(p) {
					if e.GetAttributeValue(name) != value {
						t.Logf("policy %s: %q want %q", name, e.GetAttributeValues(name), value)
					}
				}
			}
		}
		t.Fatalf("projection refused: %v", err)
	}
	if err := w.ObservePolicy(ctx, p); err != nil {
		t.Fatal("projected policy unreadable")
	}
	initial := "original orbit fern harbor 19"
	next := "  É 🔑 New native password 7!  "
	// A directory sync doesn't write to gets no password and no policy.
	w.OnlyWhereSynced(func(context.Context, string) (bool, error) { return false, nil })
	// The log names the reason; the error stays ErrPersonDirectory.
	if err := w.ProjectPolicy(ctx, p); !errors.Is(err, ErrNotSyncedHere) || !errors.Is(err, ErrPersonDirectory) {
		t.Fatalf("policy for a directory sync doesn't write to: %v", err)
	}
	if outcome, err := w.WritePassword(ctx, "alice", "", next, p); outcome != accountstate.NotSent || !errors.Is(err, ErrPersonDirectory) {
		t.Fatalf("password for a directory sync doesn't write to: %s %v", outcome, err)
	}
	var asked string
	w.OnlyWhereSynced(func(_ context.Context, identity string) (bool, error) { asked = identity; return true, nil })
	if err := w.ProjectPolicy(ctx, p); err != nil || !strings.Contains(asked, directory.UsersBaseDN) {
		t.Fatalf("policy for the directory sync writes to: %v, asked about %q", err, asked)
	}
	if err := w.VerifyCurrent(ctx, "alice", "wrong", p); !errors.Is(err, ErrPersonCurrent) {
		t.Fatalf("wrong current: %v", err)
	}
	if !directory.StartTLS && strings.HasPrefix(directory.URL, "ldap://") {
		if out, err := w.WritePassword(ctx, "alice", "wrong", next, p); out != accountstate.NotSent || !errors.Is(err, ErrPersonCurrent) {
			t.Fatalf("wrong current allowed a plaintext password write: %s %v", out, err)
		}
	}
	if err := w.VerifyCurrent(ctx, "alice", initial, p); err != nil {
		t.Fatalf("current bind: %v", err)
	}
	if out, err := w.WritePassword(ctx, "alice", initial, next, p); out != accountstate.Succeeded || err != nil {
		t.Fatalf("change: %s %v", out, err)
	}
	if err := w.VerifyCurrent(ctx, "alice", next, p); err != nil {
		t.Fatal("changed bytes cannot bind")
	}
	if err := w.VerifyCurrent(ctx, "alice", strings.TrimSpace(next), p); !errors.Is(err, ErrPersonCurrent) {
		t.Fatal("bytes were normalized")
	}
	second := "Another native password 8!"
	if out, err := w.WritePassword(ctx, "alice", next, second, p); out != accountstate.Succeeded || err != nil {
		t.Fatal("second password write", err)
	}
	if out, _ := w.WritePassword(ctx, "alice", second, next, p); out != accountstate.Rejected {
		t.Fatal("history bypass")
	}
	next = second
	// With syntax checking off, 389 DS accepts a password containing a word
	// from the person's own entry, which Grant's rules allow.
	ownName := "Alice keeps her native password 9!"
	if out, err := w.WritePassword(ctx, "alice", next, ownName, p); out != accountstate.Succeeded || err != nil {
		t.Fatalf("own-entry word refused: %s %v", out, err)
	}
	next = ownName
	for _, username := range []string{"service-fixture", "grant", "administrator", "missing", "alice,ou=services", application.SignInTimingUsername} {
		if out, _ := w.WritePassword(ctx, username, "", next, p); out != accountstate.NotSent {
			t.Fatal("nonperson target admitted")
		}
	}
	// Effective drift refuses preclaim verification and every later write.
	drift := p
	drift.MinimumLength = 16
	if err = w.ObservePolicy(ctx, drift); !errors.Is(err, ErrPersonPolicy) {
		t.Fatal("policy drift ignored")
	}
	if out, _ := w.WritePassword(ctx, "alice", next, "New final comet pasture 84!", drift); out != accountstate.NotSent {
		t.Fatal("write through drift")
	}
	for _, value := range []string{"Aa7!" + strings.Repeat("é", 6), "Aa7!" + strings.Repeat("🔑", 60)} {
		if out, err := w.WritePassword(ctx, "alice", next, value, p); out != accountstate.Succeeded || err != nil {
			t.Fatalf("unicode bounds: %s %v", out, err)
		}
		next = value
	}
	// Recovery's underlying restricted adapter can reset an expired value without
	// the old password. The public recovery/enrollment commands remain disabled.
	aging := p
	aging.MaximumAgeSeconds = 2
	if err = w.ProjectPolicy(ctx, aging); err != nil {
		t.Fatal("fixture aging projection")
	}
	if out, _ := w.WritePassword(ctx, "bob", "", "New aging fern cloud 74!", aging); out != accountstate.Succeeded {
		t.Fatal("aging write")
	}
	time.Sleep(3 * time.Second)
	if err = w.VerifyCurrent(ctx, "bob", "New aging fern cloud 74!", aging); err == nil {
		t.Fatal("directory did not expire")
	}
	if out, _ := w.WritePassword(ctx, "bob", "", "Reset expired orbit river 95!", aging); out != accountstate.Succeeded {
		t.Fatal("expired reset")
	}
	if err = w.VerifyCurrent(ctx, "bob", "Reset expired orbit river 95!", aging); err != nil {
		t.Fatal("reset cannot bind immediately")
	}
	if err = w.ProjectPolicy(ctx, p); err != nil {
		t.Fatal("restore fixture aging")
	}
}
