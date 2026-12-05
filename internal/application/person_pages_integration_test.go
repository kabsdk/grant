package application_test

import (
	"context"
	"slices"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// A delegation in a domain names the groups and roles of that domain and
// those below it: active ones, and none Grant makes itself.
func TestDelegationChoicesAreTheDomainAndBelow(t *testing.T) {
	f := setup(t)
	admin := as(bootstrapApprover(t, f))
	for _, d := range []application.CreateDomain{{Name: "apps", DisplayName: "Apps"}, {Parent: "apps", Name: "chat", DisplayName: "Chat"}, {Name: "other", DisplayName: "Other"}} {
		_, err := f.app.CreateDomain(admin, d)
		mustAllow(t, "create domain "+d.Name, err)
	}
	for name, domain := range map[string]string{"r_apps": "apps", "r_chat": "apps/chat", "r_chat_old": "apps/chat", "r_other": "other", "r_root": ""} {
		created, err := f.app.CreateRole(admin, application.CreateRole{Name: name, Domain: domain, DisplayName: name})
		mustAllow(t, "create "+name, err)
		if name == "r_chat_old" {
			mustAllow(t, "retire "+name, f.setStatus("role", created.ID, "retired"))
		}
	}
	for name, domain := range map[string]string{"g_chat": "apps/chat", "g_other": "other"} {
		_, err := f.app.CreateGroup(admin, application.CreateGroup{Name: name, Domain: domain, DisplayName: name})
		mustAllow(t, "create "+name, err)
	}
	apps, err := f.app.FindDomainByPath(admin, "apps")
	mustAllow(t, "read apps", err)
	choices, err := f.app.DelegationChoices(admin, apps.ID)
	mustAllow(t, "choices in apps", err)
	names := func(list []application.CatalogChoice) (out []string) {
		for _, c := range list {
			out = append(out, c.Domain+" "+c.Name)
		}
		return out
	}
	if got := names(choices.Roles); !slices.Equal(got, []string{"apps r_apps", "apps/chat r_chat"}) {
		t.Errorf("roles offered in apps: %q", got)
	}
	if got := names(choices.Groups); !slices.Equal(got, []string{"apps/chat g_chat"}) {
		t.Errorf("groups offered in apps: %q", got)
	}
}

// Pages offer a reset link and an email change only where they work, and
// say why not.
func TestRecoveryRefusalSaysWhy(t *testing.T) {
	f := setup(t)
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	onboarderID, ownerID, plainID, guardedID := f.user("onboarder"), f.user("chat_owner"), f.user("plain"), f.user("guarded")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	role, err := f.app.CreateRole(admin, application.CreateRole{Name: "r_onboarder", DisplayName: "Onboarder"})
	mustAllow(t, "create r_onboarder", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_onboarder", Actions: []string{application.ActionManageUsers}})
	mustAllow(t, "delegate", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: onboarderID, RoleID: role.ID})
	mustAllow(t, "assign r_onboarder", err)
	guards := f.group("g_guarded")
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: guardedID, GroupID: guards})
	mustAllow(t, "add guarded", err)
	turnResetOff(t, f, guards)

	for _, c := range []struct {
		who, of string
		actor   context.Context
		person  string
		want    string
	}{
		{"the onboarder", "a domain owner", as(onboarderID), ownerID, "they own a domain or hold a delegation"},
		{"the onboarder", "someone forgot password is off for", as(onboarderID), guardedID, "forgot password is off for them"},
		{"the onboarder", "anyone else", as(onboarderID), plainID, ""},
		{"a root owner", "a domain owner", admin, ownerID, ""},
		{"a root owner", "someone forgot password is off for", admin, guardedID, ""},
	} {
		got, err := f.app.RecoveryRefusal(c.actor, c.person)
		if err != nil || got != c.want {
			t.Errorf("%s about %s: %q, want %q: %v", c.who, c.of, got, c.want, err)
		}
	}
}

// After someone leaves, their page lists the service account passwords they
// saw that nobody has changed since, and the tokens they made for service
// accounts that still work.
func TestOffboardingListsWhatIsLeft(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	f.app.ConfigureServicePasswords(newPasswordKey(t))
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, plainID := f.user("bot_owner"), f.user("plain")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "bots", DisplayName: "Bots", Owners: []string{"bot_owner"}})
	mustAllow(t, "create bots", err)
	owner := as(ownerID)
	var bots []string
	for _, name := range []string{"su_seen", "su_token"} {
		bot, err := f.app.CreateUser(owner, application.CreateUser{Username: name, Domain: "bots", DisplayName: name, Kind: "service"})
		mustAllow(t, "create "+name, err)
		bots = append(bots, bot.ID)
	}
	syncPassword(t, f.app, "su_seen")
	_, err = f.app.ShowServicePassword(owner, "su_seen")
	mustAllow(t, "the owner sees su_seen's password", err)
	token, err := f.app.CreateAPIToken(owner, application.CreateAPIToken{UserID: bots[1], Name: "deploy"})
	mustAllow(t, "the owner makes su_token a token", err)
	_, err = f.app.CreateAPIToken(owner, application.CreateAPIToken{UserID: ownerID, Name: "laptop"})
	mustAllow(t, "the owner makes themself a token", err)

	left := func(wantSeen, wantTokens []string) {
		t.Helper()
		got, err := f.app.PersonOffboarding(admin, ownerID)
		if err != nil || !slices.Equal(got.PasswordsSeen, wantSeen) || !slices.Equal(got.TokensIssued, wantTokens) {
			t.Fatalf("left to close: seen %q, tokens %q, want %q, %q: %v", got.PasswordsSeen, got.TokensIssued, wantSeen, wantTokens, err)
		}
	}
	left([]string{"su_seen"}, []string{"su_token"})
	_, err = f.app.PersonOffboarding(as(plainID), ownerID)
	mustForbid(t, "someone who doesn't manage people reads it", err)

	_, err = f.app.ChangeServicePassword(admin, "su_seen")
	mustAllow(t, "change su_seen's password", err)
	_, err = f.app.RevokeAPIToken(admin, bots[1], token.ID)
	mustAllow(t, "revoke su_token's token", err)
	left(nil, nil)
}
