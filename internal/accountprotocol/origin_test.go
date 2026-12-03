package accountprotocol

import (
	"strings"
	"testing"
)

const csrf = Secret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

// Only an origin's shape is checked here; commands compare it with the
// configured public URL exactly.
func TestBrowserContextOriginShape(t *testing.T) {
	for _, tc := range []struct {
		origin string
		valid  bool
	}{
		{"https://accounts.example.test", true},
		{"http://127.0.0.1:8081", true},
		{"http://accounts.example.test", true},
		{"ftp://accounts.example.test", false},
		{"https://user@accounts.example.test", false},
		{"http://127.0.0.1:8081/other", false},
	} {
		if got := Valid(BrowserContext{Origin: tc.origin, CSRFToken: csrf}); got != tc.valid {
			t.Fatal("unexpected origin validation", tc.origin, got)
		}
		if got := Valid(PreauthRequest{Origin: tc.origin}); got != tc.valid {
			t.Fatal("unexpected preauthentication origin validation", tc.origin, got)
		}
	}
}

func TestPasswordBytesAndBounds(t *testing.T) {
	browser := BrowserContext{Origin: "https://accounts.example.test", CSRFToken: csrf}
	good := PasswordChange{CurrentPassword: " old ", NewPassword: "  é 🔑 �  ", Confirmation: "  é 🔑 �  ", ExpectedPolicyRevision: 1, BrowserContext: browser}
	if !Valid(good) {
		t.Fatal("valid password bytes rejected")
	}
	for _, bad := range []Password{"", "bad\x00", "bad\n", "bad\r", Password(strings.Repeat("x", 1025)), Password(strings.Repeat("é", 2049)), Password([]byte{0xff})} {
		c := good
		c.CurrentPassword = bad
		if Valid(c) {
			t.Fatalf("invalid password accepted: %q", bad)
		}
	}
	for _, change := range []func(*PasswordChange){
		func(c *PasswordChange) { c.ExpectedPolicyRevision = 0 },
		func(c *PasswordChange) { c.BrowserContext.CSRFToken = Secret(strings.Repeat("A", 42) + "B") },
		func(c *PasswordChange) { c.BrowserContext.Origin = "https://accounts.example.test/path" },
		func(c *PasswordChange) { ip := ClientIP("fe80::1%eth0"); c.BrowserContext.ClientIP = &ip },
	} {
		c := good
		change(&c)
		if Valid(c) {
			t.Fatal("invalid request accepted", c)
		}
	}
	if Valid(struct{}{}) {
		t.Fatal("unknown request type accepted")
	}
}

func TestUsernamesEmailsAndGoals(t *testing.T) {
	browser := BrowserContext{Origin: "https://accounts.example.test", CSRFToken: csrf}
	for name, want := range map[Username]bool{"alice": true, "a.b-c_d": true, "Alice": false, "-alice": false, "": false, Username(strings.Repeat("a", 64)): false} {
		if Valid(RecoveryRequest{Username: name, BrowserContext: browser}) != want {
			t.Fatal("username rule", name)
		}
	}
	for address, want := range map[Email]bool{"person@example.test": true, "Person <person@example.test>": false, "person@example.test\r\nBcc: x@y": false, "a@": false} {
		if address.valid() != want {
			t.Fatal("email rule", address)
		}
	}
}
