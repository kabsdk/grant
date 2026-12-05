package application_test

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"

	"grant/internal/application"
)

// A failed sign-in logs the username only when it is a Grant user's: what
// people type there is sometimes their password.
func TestFailedSignInsLogOnlyGrantUsernames(t *testing.T) {
	f := recoveryFixture(t)
	ctx := context.Background()
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"alice": "alice's password"}, nil); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	for _, username := range []string{"hunter2secret", "alice"} {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: username, Password: "a wrong guess", Address: "192.0.2.20"}); err == nil {
			t.Fatalf("%s signed in with a wrong password", username)
		}
	}
	if text := logged.String(); strings.Contains(text, "hunter2secret") || !strings.Contains(text, `"alice"`) {
		t.Fatalf("the log: %s", text)
	}
}
