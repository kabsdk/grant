package ldapreconcile

import (
	"context"
	"slices"
	"testing"
	"time"
)

// ReadAccount finds a person below the users base and a service account
// below theirs, with the groups that list them, and says when an entry is
// missing rather than failing.
func TestReadAccountIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	config, directory := integrationSubtree(t, ctx, "grant-account-entry")
	bot := person("entry_test_bot", 30102)
	bot.Kind, bot.HomeDirectory, bot.LoginShell = "service", "/nonexistent", "/sbin/nologin"
	desired := DesiredState{
		Users: []DesiredUser{person("entry_test_alice", 30101), bot},
		Groups: []DesiredGroup{
			primaryGroup(),
			{Name: "g_entry_test_team", GIDNumber: 30110, Description: "Entry test team", Usernames: []string{"entry_test_alice"}},
		},
	}
	if result, err := Reconcile(ctx, config, desired, directory, false); err != nil || len(result.Errors) != 0 {
		t.Fatalf("reconcile: result=%+v err=%v", result, err)
	}

	alice, err := ReadAccount(ctx, config, "person", "entry_test_alice")
	if err != nil || !alice.Found || !equalDN(alice.DN, "uid=entry_test_alice,"+config.UsersBaseDN) ||
		!slices.Equal(alice.Groups, []string{"g_entry_test_team", "g_iam_user"}) || alice.Locked {
		t.Fatalf("alice: %+v %v", alice, err)
	}
	service, err := ReadAccount(ctx, config, "service", "entry_test_bot")
	if err != nil || !service.Found || !equalDN(service.DN, "uid=entry_test_bot,"+config.ServiceAccountsBaseDN) || slices.Contains(service.Groups, "g_entry_test_team") {
		t.Fatalf("service account: %+v %v", service, err)
	}
	missing, err := ReadAccount(ctx, config, "person", "entry_test_nobody")
	if err != nil || missing.Found || missing.Groups != nil {
		t.Fatalf("missing: %+v %v", missing, err)
	}
}
