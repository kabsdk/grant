package application_test

import (
	"context"
	"slices"
	"testing"

	"grant/internal/application"
)

// The requests list answers who sees and who may decide each request in one
// query. It must agree with the checks the request page and the decision
// make, for owners at each level, targeted and whole-domain delegates, a role
// that carries a delegation, and people who only asked.
func TestRequestListAgreesWithTheRequestChecks(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, subOwnerID, onboarderID, approverID, daveID, erinID := f.user("chat_owner"), f.user("bridge_owner"), f.user("onboarder"),
		f.user("approver"), f.user("dave"), f.user("erin")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	_, err = f.app.CreateDomain(admin, application.CreateDomain{Parent: "chat", Name: "bridges", DisplayName: "Bridges", Owners: []string{"bridge_owner"}})
	mustAllow(t, "create chat/bridges", err)
	owner := as(ownerID)
	for _, g := range []struct{ name, domain string }{{"g_chat_user", "chat"}, {"g_chat_admin", "chat"}, {"g_bridge", "chat/bridges"}, {"g_elsewhere", ""}} {
		_, err := f.app.CreateGroup(admin, application.CreateGroup{Name: g.name, Domain: g.domain, DisplayName: g.name})
		mustAllow(t, "create "+g.name, err)
	}
	for _, name := range []string{"r_onboarder", "r_approver", "r_chat_catalog", "r_chat_user"} {
		_, err := f.app.CreateRole(admin, application.CreateRole{Name: name, Domain: "chat", DisplayName: name})
		mustAllow(t, "create "+name, err)
	}
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_onboarder",
		Actions: []string{application.ActionApproveRequests}, Targets: []application.Target{{Type: "group", Name: "g_chat_user"}}})
	mustAllow(t, "delegate approvals for one group", err)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_approver", Actions: []string{application.ActionApproveRequests}})
	mustAllow(t, "delegate approvals for the domain", err)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_chat_catalog", Actions: []string{application.ActionManageCatalog}})
	mustAllow(t, "a role that carries a delegation", err)
	_, err = f.app.AssignRoleToUser(owner, application.UserRoleCommand{UserID: onboarderID, RoleID: roleID(t, f, "r_onboarder")})
	mustAllow(t, "appoint the onboarder", err)
	_, err = f.app.AssignRoleToUser(owner, application.UserRoleCommand{UserID: approverID, RoleID: roleID(t, f, "r_approver")})
	mustAllow(t, "appoint the approver", err)

	var requests []application.AccessRequest
	for _, ask := range []struct{ by, subject, kind, name string }{
		{daveID, "dave", "group", "g_chat_user"}, {daveID, "dave", "group", "g_chat_admin"}, {daveID, "dave", "group", "g_bridge"},
		{erinID, "erin", "group", "g_elsewhere"}, {erinID, "erin", "role", "r_chat_catalog"}, {erinID, "erin", "role", "r_chat_user"},
		{daveID, "erin", "group", "g_chat_user"}, {onboarderID, "onboarder", "group", "g_chat_admin"},
	} {
		requests = append(requests, requestAccess(t, f.app, ask.by, ask.subject, ask.kind, ask.name))
	}
	// Some are decided: one approved, one rejected, and one with a first approval.
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: requests[0].ID, ApproverUserID: ownerID, Decision: "approve"})
	mustAllow(t, "approve", err)
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: requests[2].ID, ApproverUserID: subOwnerID, Decision: "reject", Reason: "No."})
	mustAllow(t, "reject", err)

	for _, viewer := range []string{adminID, ownerID, subOwnerID, onboarderID, approverID, daveID, erinID} {
		rows, counts, err := f.app.ListRequests(ctx, viewer, application.RequestFilter{View: "all", Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		var seen, waiting, wantSeen, wantWaiting []string
		decided := 0
		for _, r := range rows {
			seen = append(seen, r.ID)
			if r.Waiting {
				waiting = append(waiting, r.ID)
			}
			if r.Status != "pending" {
				decided++
			}
		}
		for _, r := range requests {
			if ok, err := f.app.CanViewAccessRequest(ctx, r.ID, viewer); err != nil {
				t.Fatal(err)
			} else if ok {
				wantSeen = append(wantSeen, r.ID)
			}
			if ok, err := f.app.CanDecideAccessRequest(ctx, r.ID, viewer); err != nil {
				t.Fatal(err)
			} else if ok {
				wantWaiting = append(wantWaiting, r.ID)
			}
		}
		slices.Sort(seen)
		slices.Sort(waiting)
		slices.Sort(wantSeen)
		slices.Sort(wantWaiting)
		if !slices.Equal(seen, wantSeen) || !slices.Equal(waiting, wantWaiting) {
			t.Errorf("viewer %s: list sees %v waiting %v; the checks say %v and %v", viewer, seen, waiting, wantSeen, wantWaiting)
		}
		if counts.All != len(seen) || counts.Waiting != len(waiting) || counts.Decided != decided {
			t.Errorf("viewer %s: counts %+v for %d seen, %d waiting, %d decided", viewer, counts, len(seen), len(waiting), decided)
		}
		frame, err := f.app.Frame(ctx, viewer, false)
		if err != nil || frame.Waiting != counts.Waiting {
			t.Errorf("viewer %s: the top bar counts %d waiting, the list %d (%v)", viewer, frame.Waiting, counts.Waiting, err)
		}
		only, _, err := f.app.ListRequests(ctx, viewer, application.RequestFilter{View: "waiting", Limit: 100})
		if err != nil || len(only) != len(waiting) {
			t.Errorf("viewer %s: the waiting view has %d, want %d (%v)", viewer, len(only), len(waiting), err)
		}
	}
}
