package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// My account's lists: Approvals searches what waits for the viewer and
// what they decided; Your requests keeps one person's requests.
func TestRequestListViewsAndSearch(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, daveID, erinID := f.user("chat_owner"), f.user("dave"), f.user("erin")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	for _, name := range []string{"g_chat_user", "g_chat_admin", "g_chat_bots"} {
		_, err := f.app.CreateGroup(admin, application.CreateGroup{Name: name, Domain: "chat", DisplayName: "Display " + name})
		mustAllow(t, "create "+name, err)
	}
	daveUser := requestAccess(t, f.app, daveID, "dave", "group", "g_chat_user")
	erinAdmin := requestAccess(t, f.app, erinID, "erin", "group", "g_chat_admin")
	daveBots := requestAccess(t, f.app, erinID, "dave", "group", "g_chat_bots")
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: daveUser.ID, ApproverUserID: ownerID, Decision: "approve"})
	mustAllow(t, "approve", err)

	list := func(viewer string, filter application.RequestFilter) ([]string, application.RequestCounts) {
		t.Helper()
		filter.Limit = 10
		rows, counts, err := f.app.ListRequests(ctx, viewer, filter)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
		return ids, counts
	}
	same := func(what string, got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", what, got, want)
			}
		}
	}
	ids, counts := list(ownerID, application.RequestFilter{View: "waiting"})
	same("waiting", ids, daveBots.ID, erinAdmin.ID)
	if counts.Waiting != 2 || counts.ByMe != 1 || counts.Matched != 2 {
		t.Fatalf("counts: %+v", counts)
	}
	ids, _ = list(ownerID, application.RequestFilter{View: "byme"})
	same("decided by the owner", ids, daveUser.ID)
	// The search finds the person it is for, who asked, and the group by
	// name or display name, ignoring case.
	for query, want := range map[string][]string{"ERIN": {daveBots.ID, erinAdmin.ID}, "chat_admin": {erinAdmin.ID}, "display g_chat_bots": {daveBots.ID}, "nobody": nil} {
		ids, counts = list(ownerID, application.RequestFilter{View: "waiting", Query: query})
		same("search "+query, ids, want...)
		if counts.Matched != len(want) || counts.Waiting != 2 {
			t.Fatalf("search %s: %+v", query, counts)
		}
	}
	ids, _ = list(ownerID, application.RequestFilter{View: "all", Offset: 1})
	if len(ids) != 2 {
		t.Fatal("offset:", ids)
	}

	// Dave's own: what waits, and what was decided. Someone else's view of
	// his requests keeps only those it may see.
	ids, _ = list(daveID, application.RequestFilter{View: "pending", SubjectID: daveID})
	same("dave's waiting", ids, daveBots.ID)
	ids, _ = list(daveID, application.RequestFilter{View: "decided", SubjectID: daveID})
	same("dave's decided", ids, daveUser.ID)
	ids, _ = list(erinID, application.RequestFilter{View: "pending", SubjectID: erinID})
	same("erin's waiting", ids, erinAdmin.ID)

	mine, waiting, approver, err := f.app.RequestsWaitingFor(ctx, daveID)
	if err != nil || mine != 1 || waiting != 0 || approver {
		t.Fatal("dave's menu:", mine, waiting, approver, err)
	}
	mine, waiting, approver, err = f.app.RequestsWaitingFor(ctx, ownerID)
	if err != nil || mine != 0 || waiting != 2 || !approver {
		t.Fatal("the owner's menu:", mine, waiting, approver, err)
	}
}

// A request's page shows the groups approving brings, through includes, and
// which the person already has; and their earlier requests for the same role.
func TestRequestViewShowsWhatItBringsAndWhatCameBefore(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, erinID := f.user("wiki_owner"), f.user("erin")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "wiki", DisplayName: "Wiki", Owners: []string{"wiki_owner"}})
	mustAllow(t, "create wiki", err)
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_wiki_editor", Domain: "wiki", DisplayName: "Wiki editor"})
	mustAllow(t, "role", err)
	group := func(name string) string {
		t.Helper()
		g, err := f.app.CreateGroup(admin, application.CreateGroup{Name: name, Domain: "wiki", DisplayName: name})
		mustAllow(t, name, err)
		return g.ID
	}
	editors, viewers := group("g_wiki_editors"), group("g_wiki_viewers")
	group("g_wiki_readers") // in the domain, but the role doesn't bring it
	editor := roleID(t, f, "r_wiki_editor")
	_, err = f.app.AddRoleGroupGrant(admin, application.RoleGroupGrantCommand{SourceRoleID: editor, GrantedGroupID: editors})
	mustAllow(t, "role gives editors", err)
	_, err = f.app.AddGroupGrant(admin, application.GroupGrantCommand{SourceGroupID: editors, GrantedGroupID: viewers})
	mustAllow(t, "editors include viewers", err)
	ends := application.Today().AddDate(0, 1, 0)
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: erinID, GroupID: viewers, EndsOn: &ends})
	mustAllow(t, "erin views", err)

	earlier := requestAccess(t, f.app, erinID, "erin", "role", "r_wiki_editor")
	_, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: earlier.ID, ApproverUserID: ownerID, Decision: "reject", Reason: "Not yet."})
	mustAllow(t, "reject", err)
	now := requestAccess(t, f.app, erinID, "erin", "role", "r_wiki_editor")

	v, err := f.app.RequestView(ctx, erinID, now.ID)
	mustAllow(t, "erin's view", err)
	if !v.CanWithdraw || v.CanDecide || v.Rights || len(v.Earlier) != 1 || v.Earlier[0].ID != earlier.ID || len(v.History) == 0 {
		t.Fatalf("erin's view: %+v", v)
	}
	if len(v.Brings) != 2 || v.Brings[0].Name != "g_wiki_editors" || v.Brings[0].Has ||
		v.Brings[1].Name != "g_wiki_viewers" || !v.Brings[1].Has || v.Brings[1].Until == nil || !v.Brings[1].Until.Equal(ends) {
		t.Fatalf("brings: %+v", v.Brings)
	}
	v, err = f.app.RequestView(ctx, ownerID, now.ID)
	mustAllow(t, "the owner's view", err)
	if !v.CanDecide || v.CanWithdraw || v.Decided {
		t.Fatalf("the owner's view: %+v", v)
	}
	v, err = f.app.RequestView(ctx, ownerID, earlier.ID)
	mustAllow(t, "the decided one", err)
	if v.CanDecide || !v.Decided || len(v.Decisions) != 1 {
		t.Fatalf("the decided one: %+v", v)
	}
	if _, err = f.app.RequestView(ctx, f.user("stranger"), now.ID); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("a stranger saw the request:", err)
	}
}
