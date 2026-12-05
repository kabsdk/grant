package application_test

import (
	"context"
	"slices"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// A domain's owners change how it is shown; its name and place never change.
func TestPatchDomainChangesOnlyHowItIsShown(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	ownerID, outsiderID := f.user("matrix_owner"), f.user("outsider")
	matrix, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}})
	mustAllow(t, "create domain", err)

	_, err = f.app.PatchDomain(as(outsiderID), application.DomainPatch{ID: matrix.ID, DisplayName: "Taken"})
	mustForbid(t, "someone else renames the domain", err)
	if _, err := f.app.PatchDomain(as(ownerID), application.DomainPatch{ID: matrix.ID, DisplayName: "  "}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("an empty display name: %v", err)
	}

	before := len(f.recorder.Snapshot())
	renamed, err := f.app.PatchDomain(as(ownerID), application.DomainPatch{ID: matrix.ID, DisplayName: " Matrix chat ", Description: "Chat rooms",
		ExpectedRevision: matrix.Revision})
	mustAllow(t, "the owner renames the domain", err)
	if renamed.DisplayName != "Matrix chat" || renamed.Description != "Chat rooms" || renamed.Path != "matrix" || renamed.Revision != matrix.Revision+1 {
		t.Fatalf("renamed: %+v", renamed)
	}
	var events []string
	for _, event := range f.recorder.Snapshot()[before:] {
		events = append(events, event.Kind())
		if generic, ok := event.(change.GenericEvent); ok && generic.Data["domain_id"] != matrix.ID {
			t.Fatalf("audit data: %v", generic.Data)
		}
	}
	if !slices.Equal(events, []string{"domain.updated"}) {
		t.Fatalf("audit events: %v", events)
	}

	if _, err := f.app.PatchDomain(as(ownerID), application.DomainPatch{ID: matrix.ID, DisplayName: "Stale", ExpectedRevision: matrix.Revision}); !application.IsKind(err, application.KindPrecondition) {
		t.Fatalf("a stale revision: %v", err)
	}
	before = len(f.recorder.Snapshot())
	same, err := f.app.PatchDomain(as(ownerID), application.DomainPatch{ID: matrix.ID, DisplayName: "Matrix chat", Description: "Chat rooms"})
	mustAllow(t, "saving without a change", err)
	if same.Revision != renamed.Revision || len(f.recorder.Snapshot()) != before {
		t.Fatalf("an unchanged save moved the revision to %d or recorded %d events", same.Revision, len(f.recorder.Snapshot())-before)
	}

	for _, path := range []string{"", "ldap"} {
		builtin, err := f.app.FindDomainByPath(ctx, path)
		mustAllow(t, "find "+path, err)
		if _, err := f.app.PatchDomain(as(adminID), application.DomainPatch{ID: builtin.ID, DisplayName: "Renamed"}); !application.IsKind(err, application.KindImmutable) {
			t.Fatalf("renaming the built-in %q domain: %v", path, err)
		}
	}

	_, err = f.app.SetDomainStatus(as(adminID), application.DomainStatus{Path: "matrix", Status: "retired"})
	mustAllow(t, "retire the domain", err)
	if _, err := f.app.PatchDomain(as(adminID), application.DomainPatch{ID: matrix.ID, DisplayName: "Retired"}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("renaming a retired domain: %v", err)
	}
}

// A new group or role takes its request settings at once; without them it
// gets the defaults: requestable, one approval, direct adds.
func TestCreateTakesRequestSettings(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	quiet := &application.RequestSettings{Requestable: false, DirectAdd: false, ApprovalsRequired: 2}
	group, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_quiet", DisplayName: "Quiet", Requests: quiet})
	mustAllow(t, "create a group with settings", err)
	role, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_quiet", DisplayName: "Quiet", Requests: quiet})
	mustAllow(t, "create a role with settings", err)
	g, err := f.app.GetGroup(ctx, group.ID)
	mustAllow(t, "get group", err)
	r, err := f.app.GetRole(ctx, role.ID)
	mustAllow(t, "get role", err)
	if g.Requestable || g.DirectAdd || g.ApprovalsRequired != 2 || r.Requestable || r.DirectAdd || r.ApprovalsRequired != 2 {
		t.Fatalf("stored settings: group %+v role %+v", g, r)
	}

	plainGroup, err := f.app.GetGroup(ctx, f.group("g_plain"))
	mustAllow(t, "get plain group", err)
	plainRole, err := f.app.GetRole(ctx, f.role("r_plain"))
	mustAllow(t, "get plain role", err)
	if !plainGroup.Requestable || !plainGroup.DirectAdd || plainGroup.ApprovalsRequired != 1 ||
		!plainRole.Requestable || !plainRole.DirectAdd || plainRole.ApprovalsRequired != 1 {
		t.Fatalf("default settings: group %+v role %+v", plainGroup, plainRole)
	}

	for _, approvals := range []int{0, 6} {
		bad := &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: approvals}
		if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_bad", DisplayName: "Bad", Requests: bad}); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("a group needing %d approvals: %v", approvals, err)
		}
		if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_bad", DisplayName: "Bad", Requests: bad}); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("a role needing %d approvals: %v", approvals, err)
		}
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_bad", DisplayName: "Bad"}); err != nil {
		t.Fatalf("a refused name stayed taken: %v", err)
	}
}

// Home's counts leave out what is retired, the break-glass account and the root.
func TestTotalsCountWhatIsInUse(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapApprover(t, f)
	before, err := f.app.Totals(ctx)
	mustAllow(t, "totals", err)

	f.user("alice")
	gone := f.user("gone")
	mustAllow(t, "retire a person", f.setStatus("user", gone, "retired"))
	_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "su_bot", DisplayName: "Bot", Kind: application.UserKindService})
	mustAllow(t, "create a service account", err)
	f.group("g_one")
	mustAllow(t, "retire a group", f.setStatus("group", f.group("g_gone"), "retired"))
	f.role("r_one")
	_, err = f.app.CreateDomain(ctx, application.CreateDomain{Name: "matrix", DisplayName: "Matrix"})
	mustAllow(t, "create a domain", err)
	_, err = f.app.CreateDomain(ctx, application.CreateDomain{Name: "old", DisplayName: "Old"})
	mustAllow(t, "create a domain", err)
	_, err = f.app.SetDomainStatus(ctx, application.DomainStatus{Path: "old", Status: "retired"})
	mustAllow(t, "retire a domain", err)
	_, err = f.app.CreateService(ctx, application.CreateService{Name: "chat", Domain: "matrix", DisplayName: "Chat"})
	mustAllow(t, "create a service", err)

	after, err := f.app.Totals(ctx)
	mustAllow(t, "totals", err)
	want := application.Totals{People: before.People + 1, ServiceAccounts: before.ServiceAccounts + 1, Groups: before.Groups + 1,
		Roles: before.Roles + 1, Domains: before.Domains + 1, Services: before.Services + 1}
	if after != want {
		t.Fatalf("totals: got %+v, want %+v", after, want)
	}
	if before.People != 0 || before.Domains != 1 {
		t.Fatalf("the break-glass account or the root counted: %+v", before)
	}
}
