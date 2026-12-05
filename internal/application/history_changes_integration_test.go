package application_test

import (
	"context"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

func latestSummary(t *testing.T, app *application.Service, ctx context.Context, kind, id string) string {
	t.Helper()
	page, err := app.ListEntityHistoryPage(ctx, kind, id, application.Page{Limit: 1})
	if err != nil || len(page.Values) == 0 {
		t.Fatalf("%s history: %v", kind, err)
	}
	return page.Values[0].Summary
}

// An update says what changed, from what to what. A person's email address
// and Linux account details show only to those who manage people.
func TestHistorySaysWhatChanged(t *testing.T) {
	f := setup(t)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	alice, err := app.CreateUser(admin, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"})
	mustAllow(t, "create alice", err)
	shell, email := "/bin/zsh", "alice.new@example.test"
	_, err = app.PatchUser(admin, application.UserPatch{ID: alice.ID, LoginShell: &shell, Email: &email, ExpectedRevision: revisionOf(t, f, "users", alice.ID)})
	mustAllow(t, "change alice", err)
	if got := latestSummary(t, app, admin, "user", alice.ID); got != "Updated alice: email address alice@example.test → alice.new@example.test; login shell /bin/bash → /bin/zsh." {
		t.Errorf("a root owner reads: %q", got)
	}

	// An approver at the root reads people's history, but doesn't manage them.
	approverID := f.user("approver")
	role, err := app.CreateRole(admin, application.CreateRole{Name: "r_approver", DisplayName: "Approver"})
	mustAllow(t, "create r_approver", err)
	_, err = app.CreateDelegation(admin, application.CreateDelegation{Role: "r_approver", Actions: []string{application.ActionApproveRequests}})
	mustAllow(t, "delegate", err)
	_, err = app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: approverID, RoleID: role.ID})
	mustAllow(t, "assign r_approver", err)
	page, err := app.ListEntityHistoryPage(as(approverID), "user", alice.ID, application.Page{Limit: 1})
	mustAllow(t, "the approver reads alice's history", err)
	if got := page.Values[0].Summary; got != "Updated alice: email address changed; login shell changed." {
		t.Errorf("the approver reads: %q", got)
	}
	for _, key := range []string{"email", "previous_email", "login_shell", "previous_login_shell"} {
		if _, ok := page.Values[0].Details[key]; ok {
			t.Errorf("the approver gets %s", key)
		}
	}

	group := f.group("g_changes")
	approvals, directAdd, name := 2, false, "Changed group"
	_, err = app.PatchGroup(admin, application.GroupPatch{ID: group, ApprovalsRequired: &approvals, DirectAdd: &directAdd, DisplayName: &name,
		ExpectedRevision: revisionOf(t, f, "groups", group)})
	mustAllow(t, "change the group", err)
	if got := latestSummary(t, app, admin, "group", group); !strings.Contains(got, "approvals 1 → 2") || !strings.Contains(got, "direct adds off") ||
		!strings.Contains(got, "→ “Changed group”") {
		t.Errorf("the group's update: %q", got)
	}
}

// Nobody but a root owner gives access to themself, even where they manage
// the members; a root owner's is marked in history.
func TestNobodyButARootOwnerGivesThemselfAccess(t *testing.T) {
	f := setup(t)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID := f.user("chat_owner")
	_, err := app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	group, err := app.CreateGroup(admin, application.CreateGroup{Name: "g_chat_admin", Domain: "chat", DisplayName: "Chat admins"})
	mustAllow(t, "create the group", err)
	_, err = app.AddUserToGroup(as(ownerID), application.UserGroupCommand{UserID: ownerID, GroupID: group.ID})
	mustForbid(t, "the owner adds themself", err)
	otherID := f.user("other")
	_, err = app.AddUserToGroup(as(ownerID), application.UserGroupCommand{UserID: otherID, GroupID: group.ID})
	mustAllow(t, "the owner adds someone else", err)

	root := f.user("second_root")
	_, err = app.AddDomainOwner(admin, "", "second_root")
	mustAllow(t, "make a second root owner", err)
	_, err = app.AddUserToGroup(as(root), application.UserGroupCommand{UserID: root, GroupID: group.ID})
	mustAllow(t, "a root owner adds themself", err)
	if got := latestSummary(t, app, admin, "group", group.ID); !strings.HasSuffix(got, ", given to themself.") {
		t.Errorf("history: %q", got)
	}
}
