package application_test

import (
	"context"
	"testing"

	"grant/internal/application"

	"github.com/jackc/pgx/v5"
)

// stubOnboarding lets the reset-password command run without selfservice.
type stubOnboarding struct{ sent []string }

func (s *stubOnboarding) QueueNewPersonInvitation(context.Context, pgx.Tx, string) error { return nil }
func (s *stubOnboarding) SendPasswordSetup(_ context.Context, userID string) error {
	s.sent = append(s.sent, userID)
	return nil
}

// A manage_users delegation is for a help desk. Whoever can change a
// person's email address and send them a set-password link can become that
// person, so it must stop at people who administer something: otherwise the
// help desk is one reset away from every right in Grant.
func TestDelegatedUserManagementStopsAtPeopleWhoAdminister(t *testing.T) {
	f := setup(t)
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	onboarding := &stubOnboarding{}
	f.app.ConfigurePersonOnboarding(onboarding)

	helpdeskID, plainID := f.user("helpdesk"), f.user("plain")
	rootOwnerID, chatOwnerID, onboarderID := f.user("root_owner"), f.user("chat_owner"), f.user("chat_onboarder")
	_, err := f.app.AddDomainOwner(admin, "", "root_owner")
	mustAllow(t, "make a second root owner", err)
	_, err = f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_helpdesk", DisplayName: "Help desk"})
	mustAllow(t, "create r_helpdesk", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_helpdesk", Actions: []string{application.ActionManageUsers}})
	mustAllow(t, "delegate user management", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: helpdeskID, RoleID: roleID(t, f, "r_helpdesk")})
	mustAllow(t, "assign r_helpdesk", err)
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_chat_onboarder", Domain: "chat", DisplayName: "Chat onboarder"})
	mustAllow(t, "create r_chat_onboarder", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Domain: "chat", Role: "r_chat_onboarder", Actions: []string{application.ActionManageMembers}})
	mustAllow(t, "delegate chat membership", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: onboarderID, RoleID: roleID(t, f, "r_chat_onboarder")})
	mustAllow(t, "assign r_chat_onboarder", err)

	helpdesk := as(helpdeskID)
	email := func(actor context.Context, id, address string) error {
		_, err := f.app.PatchUser(actor, application.UserPatch{ID: id, Email: &address, ExpectedRevision: revisionOf(t, f, "users", id)})
		return err
	}
	status := func(actor context.Context, id, next string) error {
		_, err := f.app.PatchUser(actor, application.UserPatch{ID: id, Status: &next, ExpectedRevision: revisionOf(t, f, "users", id)})
		return err
	}
	reset := func(actor context.Context, username string) error {
		_, err := f.app.SendPasswordReset(actor, username)
		return err
	}

	// An ordinary person is the help desk's to manage.
	mustAllow(t, "help desk corrects an ordinary person's address", email(helpdesk, plainID, "plain@new.example.test"))
	mustAllow(t, "help desk sends an ordinary person a link", reset(helpdesk, "plain"))
	if len(onboarding.sent) != 1 || onboarding.sent[0] != plainID {
		t.Fatalf("links sent: %v", onboarding.sent)
	}

	// The same two steps on anyone who administers something would hand the
	// help desk that person's rights.
	for name, id := range map[string]string{"a root owner": rootOwnerID, "a domain owner": chatOwnerID, "the holder of a delegation": onboarderID} {
		mustForbid(t, "help desk changes the address of "+name, email(helpdesk, id, "mine@attacker.example.test"))
		mustForbid(t, "help desk disables "+name, status(helpdesk, id, "disabled"))
		mustForbid(t, "help desk retires "+name, status(helpdesk, id, "retired"))
	}
	for name, username := range map[string]string{"a root owner": "root_owner", "a domain owner": "chat_owner", "the holder of a delegation": "chat_onboarder"} {
		mustForbid(t, "help desk sends a link to "+name, reset(helpdesk, username))
	}
	if len(onboarding.sent) != 1 {
		t.Fatalf("a refused link was sent: %v", onboarding.sent)
	}

	// Root owners manage everyone, and the help desk is refused nothing once
	// the person administers nothing.
	mustAllow(t, "a root owner corrects a domain owner's address", email(admin, chatOwnerID, "chat_owner@new.example.test"))
	mustAllow(t, "a root owner sends a domain owner a link", reset(admin, "chat_owner"))
	_, err = f.app.RemoveRoleFromUser(admin, application.UserRoleCommand{UserID: onboarderID, RoleID: roleID(t, f, "r_chat_onboarder")})
	mustAllow(t, "end the onboarder's role", err)
	mustAllow(t, "help desk manages a former delegate", email(helpdesk, onboarderID, "onboarder@new.example.test"))
}

// A role that carries a delegation hands its holders that delegation's
// rights. Someone allowed only to manage members, or to approve requests,
// must not decide who gets them: they could add themself to a role that
// carries more than they have.
func TestOnlyThoseWhoMayDelegateDecideWhoHoldsADelegatedRole(t *testing.T) {
	f := setup(t)
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, malloryID, daveID := f.user("chat_owner"), f.user("mallory"), f.user("dave")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	for _, name := range []string{"r_chat_members", "r_chat_catalog", "r_chat_user"} {
		_, err := f.app.CreateRole(admin, application.CreateRole{Name: name, Domain: "chat", DisplayName: name})
		mustAllow(t, "create "+name, err)
	}
	members, catalog, plain := roleID(t, f, "r_chat_members"), roleID(t, f, "r_chat_catalog"), roleID(t, f, "r_chat_user")
	owner := as(ownerID)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_chat_members",
		Actions: []string{application.ActionManageMembers, application.ActionApproveRequests}})
	mustAllow(t, "delegate membership and approvals", err)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_chat_catalog",
		Actions: []string{application.ActionManageCatalog, application.ActionManageServicePasswords}})
	mustAllow(t, "delegate the catalog", err)
	_, err = f.app.AssignRoleToUser(owner, application.UserRoleCommand{UserID: malloryID, RoleID: members})
	mustAllow(t, "the owner gives mallory the membership role", err)

	mallory := as(malloryID)
	// What the delegation is for still works.
	_, err = f.app.AssignRoleToUser(mallory, application.UserRoleCommand{UserID: daveID, RoleID: plain})
	mustAllow(t, "a membership delegate assigns an ordinary role", err)

	// But not giving out the roles that carry rights, to herself or anyone.
	_, err = f.app.AssignRoleToUser(mallory, application.UserRoleCommand{UserID: malloryID, RoleID: catalog})
	mustForbid(t, "a membership delegate takes the catalog role", err)
	_, err = f.app.AssignRoleToUser(mallory, application.UserRoleCommand{UserID: daveID, RoleID: catalog})
	mustForbid(t, "a membership delegate gives the catalog role to a friend", err)
	_, err = f.app.AssignRoleToUser(mallory, application.UserRoleCommand{UserID: daveID, RoleID: members})
	mustForbid(t, "a membership delegate shares her own delegation", err)
	if can, err := f.app.Permissions(context.Background(), malloryID, application.Scope{DomainID: lookupID(t, f, "domains", "path", "chat")}); err != nil || can[application.ActionManageCatalog] {
		t.Fatalf("mallory's rights in chat = %v (%v)", can, err)
	}

	// Nor through a request: approving one for such a role is the same gift.
	request := requestAccess(t, f.app, daveID, "", "role", "r_chat_catalog")
	_, _, err = f.app.DecideAccessRequest(mallory, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: malloryID, Decision: "approve"})
	mustForbid(t, "an approval delegate approves a request for the catalog role", err)
	_, _, err = f.app.DecideAccessRequest(owner, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: ownerID, Decision: "approve"})
	mustAllow(t, "the owner approves it", err)

	// Taking such a role away is the owners' call too.
	_, err = f.app.RemoveRoleFromUser(mallory, application.UserRoleCommand{UserID: daveID, RoleID: catalog})
	mustForbid(t, "a membership delegate removes a holder of the catalog role", err)
	_, err = f.app.RemoveRoleFromUser(owner, application.UserRoleCommand{UserID: daveID, RoleID: catalog})
	mustAllow(t, "the owner removes him", err)
}

// A UID or GID number is shared by the whole installation and lasts forever,
// so choosing one is for root owners: to move an existing account over with
// its file ownership. Left to anyone who may create a group, one large number
// ended automatic numbering for everybody.
func TestOnlyRootOwnersChooseNumbers(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID := f.user("chat_owner")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	owner := as(ownerID)

	_, err = f.app.CreateGroup(owner, application.CreateGroup{Name: "g_chat_huge", Domain: "chat", DisplayName: "Huge", GIDNumber: 2147483646})
	mustForbid(t, "a domain owner chooses a GID number", err)
	_, err = f.app.CreateUser(owner, application.CreateUser{Username: "su_chat_first", Domain: "chat", DisplayName: "Bot", Kind: "service", UIDNumber: 1000})
	mustForbid(t, "a domain owner chooses a UID number", err)
	automatic, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_chat_user", Domain: "chat", DisplayName: "Chat users"})
	mustAllow(t, "a domain owner creates a group with an automatic number", err)

	// A root owner moves an old account over with its number. One inside the
	// automatic range is skipped by later automatic numbers; one outside it
	// leaves them alone.
	kept, err := f.app.CreateGroup(admin, application.CreateGroup{Name: "g_old_staff", DisplayName: "Old staff", GIDNumber: automatic.GIDNumber + 10})
	mustAllow(t, "a root owner chooses a GID number", err)
	far, err := f.app.CreateGroup(admin, application.CreateGroup{Name: "g_old_far", DisplayName: "Far away", GIDNumber: 2147483646})
	mustAllow(t, "a root owner chooses a GID number outside the automatic range", err)
	next, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_chat_next", Domain: "chat", DisplayName: "Next"})
	if err != nil || next.GIDNumber != kept.GIDNumber+1 || far.GIDNumber != 2147483646 {
		t.Fatalf("automatic number after chosen ones = %d (kept %d, far %d): %v", next.GIDNumber, kept.GIDNumber, far.GIDNumber, err)
	}
	old, err := f.app.CreateUser(ctx, application.CreateUser{Username: "old_person", DisplayName: "Old person", Email: "old@example.test", UIDNumber: 1000})
	if err != nil || old.UIDNumber != 1000 {
		t.Fatalf("Grant's own commands keep choosing numbers: %+v %v", old, err)
	}
}

// A delegation's role comes from the delegation's domain, like its targets,
// and stays there while it carries the delegation. r_iam_user carries none:
// that would give the rights to everyone.
func TestDelegatedRolesComeFromTheDomain(t *testing.T) {
	f := setup(t)
	admin := as(bootstrapApprover(t, f))
	for _, name := range []string{"chat", "finance"} {
		_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: name, DisplayName: name})
		mustAllow(t, "create "+name, err)
	}
	for role, domain := range map[string]string{"r_chat_helpers": "chat", "r_finance_clerks": "finance"} {
		_, err := f.app.CreateRole(admin, application.CreateRole{Name: role, Domain: domain, DisplayName: role})
		mustAllow(t, "create "+role, err)
	}
	delegate := func(domain, role string) error {
		_, err := f.app.CreateDelegation(admin, application.CreateDelegation{Domain: domain, Role: role, Actions: []string{application.ActionManageMembers}})
		return err
	}
	mustKind(t, "a role from another domain", delegate("chat", "r_finance_clerks"), application.KindValidation)
	mustKind(t, "a root role for a domain", delegate("chat", "r_iam_user"), application.KindValidation)
	mustKind(t, "everyone's role", delegate("", "r_iam_user"), application.KindValidation)
	mustAllow(t, "a role from the domain", delegate("chat", "r_chat_helpers"))
	mustAllow(t, "a root delegation to a role below it", delegate("", "r_finance_clerks"))

	move := func(role, domain string) error {
		id := roleID(t, f, role)
		_, err := f.app.PatchRole(admin, application.RolePatch{ID: id, Domain: &domain, ExpectedRevision: revisionOf(t, f, "roles", id)})
		return err
	}
	mustKind(t, "move a delegated role out of its domain", move("r_chat_helpers", "finance"), application.KindConflict)
	mustAllow(t, "move a role within its delegation's domain", move("r_finance_clerks", "chat"))
}
