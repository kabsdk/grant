package application_test

import (
	"context"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// as returns a context in which userID acts through the API.
func as(userID string) context.Context {
	return change.WithActor(change.WithSource(context.Background(), "api"), userID)
}

func mustForbid(t *testing.T, what string, err error) {
	t.Helper()
	if !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("%s: want forbidden, got %v", what, err)
	}
}

func mustAllow(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func TestOwnersRunTheirDomainAndEverythingBelow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	ownerID, onboarderID := f.user("matrix_owner"), f.user("matrix_onboarder")
	rootGroup := f.group("g_everywhere")
	matrix, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}})
	mustAllow(t, "create domain", err)

	owner := as(ownerID)
	can, err := f.app.Permissions(ctx, ownerID, application.Scope{DomainID: matrix.ID})
	if err != nil || allowed(can) != 8 || can[application.ActionAdministerSystem] || !can[application.ActionManageUsers] {
		t.Fatalf("owner permissions in matrix = %v (%v)", can, err)
	}
	if can, _ := f.app.Permissions(ctx, ownerID, application.RootScope()); allowed(can) != 0 {
		t.Fatalf("owner permissions at the root = %v", can)
	}
	if anywhere, err := f.app.PermissionsAnywhere(ctx, ownerID); err != nil || !anywhere[application.ActionManageUsers] {
		t.Fatalf("domain owner cannot open service-account creation: %v (%v)", anywhere, err)
	}

	// People are made centrally. A domain owner may create service accounts in
	// their own domain and below it.
	_, err = f.app.CreateUser(owner, application.CreateUser{Username: "newcomer", DisplayName: "Newcomer", Email: "newcomer@example.test"})
	mustForbid(t, "a domain owner creates a person", err)
	_, err = f.app.CreateUser(owner, application.CreateUser{Username: "su_matrix", Domain: "matrix", DisplayName: "Bot", Kind: "service"})
	mustAllow(t, "a domain owner creates a service account", err)
	newcomer, err := f.app.CreateUser(as(adminID), application.CreateUser{Username: "newcomer", DisplayName: "Newcomer", Email: "newcomer@example.test"})
	mustAllow(t, "a root owner creates a person", err)
	users, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_matrix_user", Domain: "matrix", DisplayName: "Matrix users"})
	mustAllow(t, "create a group in the domain", err)
	_, err = f.app.CreateGroup(owner, application.CreateGroup{Name: "g_root", DisplayName: "Root"})
	mustForbid(t, "create a root group", err)
	_, err = f.app.AddUserToGroup(owner, application.UserGroupCommand{UserID: newcomer.ID, GroupID: users.ID})
	mustAllow(t, "add a member in the domain", err)
	_, err = f.app.AddUserToGroup(owner, application.UserGroupCommand{UserID: newcomer.ID, GroupID: rootGroup})
	mustForbid(t, "add a member outside the domain", err)
	bridges, err := f.app.CreateDomain(owner, application.CreateDomain{Parent: "matrix", Name: "bridges", DisplayName: "Bridges"})
	mustAllow(t, "create a subdomain", err)
	_, err = f.app.CreateGroup(owner, application.CreateGroup{Name: "g_bridge", Domain: bridges.Path, DisplayName: "Bridge"})
	mustAllow(t, "create a group below", err)
	_, err = f.app.CreateDomain(owner, application.CreateDomain{Name: "other", DisplayName: "Other"})
	mustForbid(t, "create a root domain", err)
	_, err = f.app.PatchUser(owner, application.UserPatch{Username: "matrix_onboarder", DisplayName: ptr("Renamed"), ExpectedRevision: 1})
	mustForbid(t, "edit a root user", err)
	_, err = f.app.IssueAPIToken(owner, "newcomer", "token", 3600*1e9)
	mustForbid(t, "issue an API token", err)

	// The owner approves requests for the domain and below.
	request := requestAccess(t, f.app, onboarderID, "matrix_onboarder", "group", "g_bridge")
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: ownerID, Decision: "approve"})
	mustAllow(t, "owner approves below", err)
	outside := requestAccess(t, f.app, onboarderID, "matrix_onboarder", "group", "g_everywhere")
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: outside.ID, ApproverUserID: ownerID, Decision: "approve"})
	mustForbid(t, "owner approves outside", err)

	// The API and UI always name an actor; without one they are refused.
	_, err = f.app.CreateUser(change.WithSource(ctx, "api"), application.CreateUser{Username: "anonymous", DisplayName: "Anonymous", Email: "anonymous@example.test"})
	if !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("an API command without an actor: %v", err)
	}
}

func TestDelegationsGiveSomeActions(t *testing.T) {
	f := setup(t)
	adminID := bootstrapApprover(t, f)
	ownerID, onboarderID, requesterID := f.user("matrix_owner"), f.user("matrix_onboarder"), f.user("someone")
	_, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}})
	mustAllow(t, "create domain", err)
	owner := as(ownerID)
	users, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_matrix_user", Domain: "matrix", DisplayName: "Matrix users"})
	mustAllow(t, "create group", err)
	admins, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_matrix_admin", Domain: "matrix", DisplayName: "Matrix admins"})
	mustAllow(t, "create group", err)
	onboarders, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_onboarder", Domain: "matrix", DisplayName: "Onboarders"})
	mustAllow(t, "create role", err)
	_, err = f.app.AssignRoleToUser(owner, application.UserRoleCommand{UserID: onboarderID, RoleID: onboarders.ID})
	mustAllow(t, "appoint an onboarder", err)

	// Onboarders add members to and approve requests for g_matrix_user
	// only. Users belong to no domain, so managing them isn't given here.
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder", Actions: []string{application.ActionManageUsers}})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatalf("manage users below the root: %v", err)
	}
	targeted, err := f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder",
		Actions: []string{application.ActionManageMembers, application.ActionApproveRequests}, Targets: []application.Target{{Type: "group", Name: users.Name}}})
	mustAllow(t, "delegate one group", err)
	if len(targeted.Targets) != 1 || targeted.Targets[0].Name != users.Name {
		t.Fatalf("delegation targets = %+v", targeted.Targets)
	}
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Role: "r_onboarder", Actions: []string{application.ActionManageUsers}})
	mustForbid(t, "delegate at the root", err)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder", Actions: []string{application.ActionManageOwners}})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatalf("delegating an owner-only action: %v", err)
	}
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder", Actions: []string{application.ActionManageUsers},
		Targets: []application.Target{{Type: "group", Name: users.Name}}})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatalf("manage_users limited to a group: %v", err)
	}
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder", Actions: []string{application.ActionManageMembers},
		Targets: []application.Target{{Type: "group", Name: "g_iam_user"}}})
	if err == nil || !strings.Contains(err.Error(), "matrix") {
		t.Fatalf("a target outside the domain: %v", err)
	}

	onboarder := as(onboarderID)
	_, err = f.app.CreateUser(onboarder, application.CreateUser{Username: "newcomer", DisplayName: "Newcomer", Email: "newcomer@example.test"})
	mustForbid(t, "the onboarder creates a user", err)
	newcomer, err := f.app.CreateUser(as(adminID), application.CreateUser{Username: "newcomer", DisplayName: "Newcomer", Email: "newcomer@example.test"})
	mustAllow(t, "a root owner creates the user", err)
	_, err = f.app.AddUserToGroup(onboarder, application.UserGroupCommand{UserID: newcomer.ID, GroupID: users.ID})
	mustAllow(t, "the onboarder adds a member", err)
	_, err = f.app.AddUserToGroup(onboarder, application.UserGroupCommand{UserID: newcomer.ID, GroupID: admins.ID})
	mustForbid(t, "the onboarder adds to another group", err)
	_, err = f.app.PatchGroup(onboarder, application.GroupPatch{Name: users.Name, DisplayName: ptr("Renamed"), ExpectedRevision: users.Revision})
	mustForbid(t, "the onboarder edits the group", err)
	_, err = f.app.CreateDelegation(onboarder, application.CreateDelegation{Domain: "matrix", Role: "r_onboarder", Actions: []string{application.ActionManageMembers}})
	mustForbid(t, "the onboarder delegates", err)
	_, err = f.app.CreateGroup(onboarder, application.CreateGroup{Name: "g_sneaky", Domain: "matrix", DisplayName: "Sneaky"})
	mustForbid(t, "the onboarder creates a group", err)

	request := requestAccess(t, f.app, requesterID, "someone", "group", users.Name)
	_, _, err = f.app.DecideAccessRequest(context.Background(), application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: onboarderID, Decision: "approve"})
	mustAllow(t, "the onboarder approves", err)
	other := requestAccess(t, f.app, requesterID, "someone", "group", admins.Name)
	_, _, err = f.app.DecideAccessRequest(context.Background(), application.DecideAccessRequest{RequestID: other.ID, ApproverUserID: onboarderID, Decision: "approve"})
	mustForbid(t, "the onboarder approves another group", err)

	// Ending the delegation takes the power away.
	_, err = f.app.EndDelegation(onboarder, targeted.ID)
	mustForbid(t, "the onboarder ends a delegation", err)
	_, err = f.app.EndDelegation(owner, targeted.ID)
	mustAllow(t, "the owner ends a delegation", err)
	_, err = f.app.RemoveUserFromGroup(onboarder, application.UserGroupCommand{UserID: newcomer.ID, GroupID: users.ID})
	mustForbid(t, "the onboarder after the delegation ended", err)
}

// TestEveryChangeNeedsAPermission calls each command that changes something
// as a signed-in user who owns nothing and holds no delegation.
func TestEveryChangeNeedsAPermission(t *testing.T) {
	f := setup(t)
	nobodyID := f.user("no_rights")
	userID := f.user("someone")
	group, other := f.group("g_target"), f.group("g_other")
	role := f.role("r_target")
	if _, err := f.app.CreateDomain(context.Background(), application.CreateDomain{Name: "apps", DisplayName: "Apps"}); err != nil {
		t.Fatal(err)
	}
	nobody := as(nobodyID)
	changes := map[string]func() error{
		"create user": func() error {
			_, err := f.app.CreateUser(nobody, application.CreateUser{Username: "x", DisplayName: "X", Email: "x@example.test"})
			return err
		},
		"edit user": func() error {
			_, err := f.app.PatchUser(nobody, application.UserPatch{ID: userID, DisplayName: ptr("X"), ExpectedRevision: 1})
			return err
		},
		"disable user": func() error {
			_, err := f.app.PatchUser(nobody, application.UserPatch{ID: userID, Status: ptr("disabled"), ExpectedRevision: 1})
			return err
		},
		"create group": func() error {
			_, err := f.app.CreateGroup(nobody, application.CreateGroup{Name: "g_x", DisplayName: "X"})
			return err
		},
		"edit group": func() error {
			_, err := f.app.PatchGroup(nobody, application.GroupPatch{ID: group, DisplayName: ptr("X"), ExpectedRevision: 1})
			return err
		},
		"create role": func() error {
			_, err := f.app.CreateRole(nobody, application.CreateRole{Name: "r_x", DisplayName: "X"})
			return err
		},
		"retire role": func() error {
			_, err := f.app.PatchRole(nobody, application.RolePatch{ID: role, Status: ptr("retired"), ExpectedRevision: 1})
			return err
		},
		"add member": func() error {
			_, err := f.app.AddUserToGroup(nobody, application.UserGroupCommand{UserID: userID, GroupID: group})
			return err
		},
		"assign role": func() error {
			_, err := f.app.AssignRoleToUser(nobody, application.UserRoleCommand{UserID: userID, RoleID: role})
			return err
		},
		"nest groups": func() error {
			_, err := f.app.AddGroupGrant(nobody, application.GroupGrantCommand{SourceGroupID: group, GrantedGroupID: other})
			return err
		},
		"give a group to a role": func() error {
			_, err := f.app.AddRoleGroupGrant(nobody, application.RoleGroupGrantCommand{SourceRoleID: role, GrantedGroupID: group})
			return err
		},
		"create domain": func() error {
			_, err := f.app.CreateDomain(nobody, application.CreateDomain{Name: "x", DisplayName: "X"})
			return err
		},
		"retire domain": func() error {
			_, err := f.app.SetDomainStatus(nobody, application.DomainStatus{Path: "apps", Status: "retired", ExpectedRevision: 1})
			return err
		},
		"add an owner": func() error {
			_, err := f.app.AddDomainOwner(nobody, "apps", "no_rights")
			return err
		},
		"delegate": func() error {
			_, err := f.app.CreateDelegation(nobody, application.CreateDelegation{Domain: "apps", Role: "r_target", Actions: []string{application.ActionManageMembers}})
			return err
		},
		"issue API token": func() error {
			_, err := f.app.IssueAPIToken(nobody, "someone", "token", 3600*1e9)
			return err
		},
		"read history": func() error {
			_, err := f.app.ListEntityHistoryPage(nobody, "group", group, application.Page{Limit: 10})
			return err
		},
		"read the audit log": func() error {
			_, err := f.app.ListAuditHistoryPage(nobody, application.Page{Limit: 10})
			return err
		},
		"preview impact": func() error {
			_, err := f.app.PreviewImpact(nobody, "group", "g_target")
			return err
		},
	}
	for name, change := range changes {
		mustForbid(t, name, change())
	}
	// Anyone may ask for anything requestable, for anyone.
	if _, _, err := f.app.CreateAccessRequest(nobody, application.CreateAccessRequest{RequesterUserID: nobodyID, SubjectUsername: "someone",
		TargetType: "group", TargetName: "g_target", IdempotencyKey: "ask", RequestHash: "ask"}); err != nil {
		t.Fatalf("a request for someone else: %v", err)
	}
}

// allowed counts the actions a permission map allows.
func allowed(can map[string]bool) int {
	count := 0
	for _, ok := range can {
		if ok {
			count++
		}
	}
	return count
}
