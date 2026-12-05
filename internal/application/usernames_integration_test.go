package application_test

import (
	"context"
	"strings"
	"testing"

	"grant/internal/application"
)

// New usernames keep to what Linux, systemd and SSSD all accept.
func TestNewUsernamesAreLowercaseLettersDigitsAndUnderscores(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	create := func(username string) error {
		_, err := f.app.CreateUser(ctx, application.CreateUser{Username: username, DisplayName: "Someone", Email: username + "@example.test"})
		return err
	}
	for _, valid := range []string{"alice", "alice_2", "u2", "a" + strings.Repeat("b", 30)} {
		if err := create(valid); err != nil {
			t.Fatalf("%q refused: %v", valid, err)
		}
	}
	for _, invalid := range []string{"alice.smith", "alice-smith", "Alice", "2alice", "_alice", "a" + strings.Repeat("b", 31)} {
		if err := create(invalid); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("%q accepted: %v", invalid, err)
		}
	}
}

func TestPasswordSignInIgnoresTheUsernamesCase(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(ctx, "admin recovery password", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	alice := f.user("alice")
	verifier := &recordingLDAPPasswordVerifier{passwords: map[string]string{"alice": "alice password"}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, verifier, nil); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: " Alice ", Password: "alice password"})
	if err != nil {
		t.Fatal(err)
	}
	if principal, err := f.app.AuthenticateWebSession(ctx, session.Token); err != nil || principal.UserID != alice {
		t.Fatalf("signed in as %+v: %v", principal, err)
	}
	if len(verifier.calls) != 1 || verifier.calls[0] != "alice" {
		t.Fatalf("directory asked about %v", verifier.calls)
	}
}
