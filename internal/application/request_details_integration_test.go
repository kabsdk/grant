package application_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
)

// ask files a request with a duration and a reason.
func ask(f *fixture, requesterID, subject, kind, name, duration, reason string) (application.AccessRequest, error) {
	key := "ask-" + subject + "-" + name + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	request, _, err := f.app.CreateAccessRequest(context.Background(), application.CreateAccessRequest{RequesterUserID: requesterID,
		SubjectUsername: subject, TargetType: kind, TargetName: name, Duration: duration, Reason: reason, IdempotencyKey: key, RequestHash: key})
	return request, err
}

func mustKind(t *testing.T, what string, err error, kind application.ErrorKind) {
	t.Helper()
	if !application.IsKind(err, kind) {
		t.Fatalf("%s: want %s, got %v", what, kind, err)
	}
}

// A request says how long, within the time limit, counted from approval.
// Each approver may shorten it, never lengthen it, and the shortest choice
// is given. Rejecting needs a reason. Direct access with a last day can be
// kept longer; with none there is nothing to ask for.
func TestRequestsSayHowLong(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	carol, bob, dave := f.user("carol"), f.user("bob"), f.user("dave")
	first, second := f.user("first_owner"), f.user("second_owner")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "team", DisplayName: "Team", Owners: []string{"first_owner", "second_owner"}})
	mustAllow(t, "domain", err)
	team, err := f.app.CreateGroup(admin, application.CreateGroup{Name: "g_team", Domain: "team", DisplayName: "Team",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 2, TimeLimit: "3m"}})
	mustAllow(t, "g_team", err)
	open, err := f.app.CreateGroup(admin, application.CreateGroup{Name: "g_open", Domain: "team", DisplayName: "Open"})
	mustAllow(t, "g_open", err)
	today := application.Today()

	_, err = ask(f, carol, "carol", "group", "g_team", "1y", "")
	mustKind(t, "longer than the limit", err, application.KindValidation)
	_, err = ask(f, carol, "carol", "group", "g_team", "2w", "")
	mustKind(t, "an unknown duration", err, application.KindValidation)
	_, err = ask(f, carol, "carol", "group", "g_team", "", strings.Repeat("é", 501))
	mustKind(t, "a long reason", err, application.KindValidation)
	request, err := ask(f, carol, "carol", "group", "g_team", "", " For the migration. ")
	mustAllow(t, "ask for the limit", err)
	if request.Duration != "3m" || request.Gives != "3m" || request.Reason != "For the migration." || request.KeepLonger {
		t.Fatalf("asked: %+v", request)
	}

	decide := func(by, decision, duration, reason string) (application.AccessRequest, error) {
		out, _, err := f.app.DecideAccessRequest(as(by), application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: by,
			Decision: decision, Duration: duration, Reason: reason})
		return out, err
	}
	_, err = decide(first, "reject", "", " ")
	mustKind(t, "reject without a reason", err, application.KindValidation)
	_, err = decide(first, "approve", "6m", "")
	mustKind(t, "approve for longer", err, application.KindValidation)
	_, err = decide(first, "reject", "1m", "No.")
	mustKind(t, "reject with a duration", err, application.KindValidation)
	request, err = decide(first, "approve", "1m", "")
	mustAllow(t, "first approval, shorter", err)
	if request.Status != "pending" || request.Gives != "1m" {
		t.Fatalf("after one approval: %s gives %s", request.Status, request.Gives)
	}
	_, err = decide(second, "approve", "3m", "")
	mustKind(t, "the second approver lengthens the first's choice", err, application.KindValidation)
	request, err = decide(second, "approve", "", "")
	mustAllow(t, "second approval", err)
	month := day(application.LimitEnd("1m", today))
	if request.Status != "approved" || !sameDay(request.EndsOn, month) || !sameDay(endOf(t, f, "user_group_memberships", "group_id", carol, team.ID), month) {
		t.Fatalf("approved: %s, ends %v", request.Status, request.EndsOn)
	}
	decisions, err := f.app.ListApprovalDecisions(ctx, request.ID)
	mustAllow(t, "decisions", err)
	if len(decisions) != 2 || decisions[0].Duration != "1m" || decisions[1].Duration != "1m" || decisions[0].ApproverName == "" {
		t.Fatalf("decisions: %+v", decisions)
	}

	// Keeping it longer: the new last day must be later than the one she has.
	_, err = f.app.SetAccessEnd(admin, application.AccessEnd{UserID: carol, Kind: "group", TargetID: team.ID, EndsOn: day(today.AddDate(0, 0, 20))})
	mustAllow(t, "carol's end in 20 days", err)
	_, err = ask(f, carol, "carol", "group", "g_team", "1w", "")
	mustKind(t, "keep for less than she has", err, application.KindValidation)
	request, err = ask(f, carol, "carol", "group", "g_team", "1m", "Still migrating.")
	mustAllow(t, "keep it longer", err)
	if !request.KeepLonger || request.Duration != "1m" {
		t.Fatalf("keep: %+v", request)
	}
	_, err = decide(first, "approve", "", "")
	mustAllow(t, "approve keeping", err)
	request, err = decide(second, "approve", "", "")
	mustAllow(t, "approve keeping", err)
	if request.Status != "approved" || !sameDay(endOf(t, f, "user_group_memberships", "group_id", carol, team.ID), month) {
		t.Fatalf("kept until %v", endOf(t, f, "user_group_memberships", "group_id", carol, team.ID))
	}

	// With no end there is nothing to keep; a rejection says why.
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: bob, GroupID: open.ID})
	mustAllow(t, "bob in g_open", err)
	_, err = ask(f, bob, "bob", "group", "g_open", "", "")
	mustKind(t, "bob already has it with no end", err, application.KindConflict)
	request, err = ask(f, dave, "dave", "group", "g_open", "none", "")
	mustAllow(t, "dave asks with no end", err)
	if request.Gives != "none" {
		t.Fatalf("dave's request gives %q", request.Gives)
	}
	_, err = decide(first, "reject", "", "Ask for g_team instead.")
	mustAllow(t, "reject dave", err)

	var summaries []string
	for _, id := range []string{carol, dave} {
		history, err := f.app.ListEntityHistoryPage(ctx, "user", id, application.Page{Limit: 50})
		mustAllow(t, "history", err)
		for _, event := range history.Values {
			summaries = append(summaries, event.Summary)
		}
	}
	text := strings.Join(summaries, "\n")
	monthText := month.Format(time.DateOnly)
	for _, want := range []string{
		"Requested g_team for carol for 3 months.",
		"Approved g_team for carol for 1 month; asked for 3 months.",
		"Request approved: carol has g_team until " + monthText + ".",
		"Asked to keep g_team longer for carol, for 1 month from approval.",
		"Moved the end of g_team for carol to " + monthText + ", by an approved request.",
		"Requested g_open for dave with no end.",
		"Rejected g_open for dave: Ask for g_team instead.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("history lacks %q:\n%s", want, text)
		}
	}
}

// My account asks through a service, for durations up to the role's limit.
// A role held until a last day can be kept longer there, for a duration that
// ends later. The request remembers the service, and says when the service
// no longer offers the role.
func TestMyAccountAsksForHowLong(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	erin := f.user("erin")
	role, err := f.app.CreateRole(admin, application.CreateRole{Name: "r_wiki", DisplayName: "Wiki editor",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1, TimeLimit: "6m"}})
	mustAllow(t, "role", err)
	service, err := f.app.CreateService(admin, application.CreateService{Name: "wiki", DisplayName: "Wiki"})
	mustAllow(t, "service", err)
	mustAllow(t, "offer", second(f.app.AddServiceRole(admin, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_wiki"})))
	offered := func() application.PersonServiceRole {
		t.Helper()
		services, err := f.app.PersonServices(ctx, erin)
		mustAllow(t, "services", err)
		if len(services) != 1 || len(services[0].Roles) != 1 {
			t.Fatalf("services: %+v", services)
		}
		return services[0].Roles[0]
	}
	if r := offered(); r.State != "available" || !slices.Equal(r.Durations, []string{"1w", "1m", "3m", "6m"}) || r.Duration != "6m" || r.EndsOn != nil {
		t.Fatalf("before asking: %+v", r)
	}
	_, err = f.app.RequestServiceRole(ctx, erin, service.ID, role.ID, "1y", "")
	mustKind(t, "longer than the limit", err, application.KindValidation)
	request, err := f.app.RequestServiceRole(ctx, erin, service.ID, role.ID, "3m", "For the docs.")
	mustAllow(t, "ask", err)
	if request.Service != "wiki" || request.ServiceDisplayName != "Wiki" || !request.ServiceOffers || request.Reason != "For the docs." || request.Duration != "3m" {
		t.Fatalf("asked: %+v", request)
	}
	_, _, err = f.app.DecideAccessRequest(admin, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: adminID, Decision: "approve"})
	mustAllow(t, "approve", err)
	ends := day(application.LimitEnd("3m", application.Today()))
	r := offered()
	if r.State != "held" || !sameDay(r.EndsOn, ends) || !slices.Equal(r.Durations, []string{"6m"}) || r.Duration != "6m" {
		t.Fatalf("held: %+v", r)
	}
	_, err = f.app.RequestServiceRole(ctx, erin, service.ID, role.ID, "1m", "")
	mustKind(t, "keep for less than she has", err, application.KindValidation)
	keep, err := f.app.RequestServiceRole(ctx, erin, service.ID, role.ID, "6m", "")
	mustAllow(t, "keep it longer", err)
	if !keep.KeepLonger || offered().State != "keeping" {
		t.Fatalf("keeping: %+v %s", keep, offered().State)
	}
	waiting, _, err := f.app.ListRequests(ctx, erin, application.RequestFilter{View: "pending", SubjectID: erin, Limit: 10})
	mustAllow(t, "her waiting requests", err)
	decided, _, err := f.app.ListRequests(ctx, erin, application.RequestFilter{View: "decided", SubjectID: erin, Limit: 10})
	mustAllow(t, "her decided requests", err)
	if len(waiting) != 1 || !waiting[0].KeepLonger || waiting[0].ServiceDisplayName != "Wiki" || waiting[0].Duration != "6m" ||
		len(decided) != 1 || decided[0].Status != "approved" || !sameDay(decided[0].EndsOn, ends) {
		t.Fatalf("her requests: %+v %+v", waiting, decided)
	}
	mustAllow(t, "stop offering", second(f.app.RemoveServiceRole(admin, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_wiki"})))
	keep, err = f.app.FindAccessRequest(ctx, keep.ID)
	mustAllow(t, "find", err)
	if keep.Service != "wiki" || keep.ServiceOffers {
		t.Fatalf("after the service dropped it: %+v", keep)
	}
}

// One person makes at most 30 requests an hour, however they ask: each
// emails its approvers. A replayed request isn't a new one.
func TestRequestsArePacedPerPerson(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	admin := as(bootstrapApprover(t, f))
	carol := f.user("carol")
	f.user("team_owner")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "team", DisplayName: "Team", Owners: []string{"team_owner"}})
	mustAllow(t, "domain", err)
	_, err = f.app.CreateGroup(admin, application.CreateGroup{Name: "g_team", Domain: "team", DisplayName: "Team",
		Requests: &application.RequestSettings{Requestable: true, ApprovalsRequired: 1}})
	mustAllow(t, "g_team", err)
	create := func(key string) (application.AccessRequest, bool, error) {
		return f.app.CreateAccessRequest(as(carol), application.CreateAccessRequest{RequesterUserID: carol, TargetType: "group", TargetName: "g_team",
			IdempotencyKey: key, RequestHash: key})
	}
	for i := range application.RequestsPerHour {
		request, _, err := create("paced-" + strconv.Itoa(i))
		mustAllow(t, "request "+strconv.Itoa(i+1), err)
		_, err = f.app.CancelAccessRequest(as(carol), request.ID)
		mustAllow(t, "withdraw", err)
	}
	_, _, err = create("paced-over")
	mustKind(t, "a request over the limit", err, application.KindRateLimited)
	if _, replayed, err := create("paced-0"); err != nil || !replayed {
		t.Fatalf("a replay over the limit: replayed=%v err=%v", replayed, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE access_requests SET created_at=created_at-interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	_, _, err = create("paced-later")
	mustAllow(t, "a request an hour later", err)
}
