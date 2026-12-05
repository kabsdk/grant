package application_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/clock"
)

// Activity is every change for root owners: by period, kind, who and names.
func TestActivityListsEveryChangeForRootOwners(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	alice, err := app.CreateUser(admin, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"})
	mustAllow(t, "create alice", err)
	bob, err := app.CreateUser(admin, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"})
	mustAllow(t, "create bob", err)
	group, err := app.CreateGroup(admin, application.CreateGroup{Name: "g_activity", DisplayName: "Activity"})
	mustAllow(t, "create group", err)
	_, err = app.AddUserToGroup(admin, application.UserGroupCommand{UserID: alice.ID, GroupID: group.ID})
	mustAllow(t, "add alice", err)
	request, _, err := app.CreateAccessRequest(as(bob.ID), application.CreateAccessRequest{RequesterUserID: bob.ID, SubjectUsername: "bob",
		TargetType: "group", TargetName: "g_activity", IdempotencyKey: "activity-bob", RequestHash: "activity-bob"})
	mustAllow(t, "bob asks", err)
	_, _, err = app.DecideAccessRequest(admin, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: adminID, Decision: "approve"})
	mustAllow(t, "approve bob", err)
	// A sign-in today, and a change three days ago.
	if _, err := f.pool.Exec(ctx, `INSERT INTO audit_events(event_type,source,payload,occurred_at) VALUES
		('web_session.created','ui','{}',now()),('domain.updated','api','{}',now()-interval '3 days')`); err != nil {
		t.Fatal(err)
	}

	list := func(filter application.ActivityFilter) application.ActivityPage {
		t.Helper()
		if filter.Limit == 0 {
			filter.Limit = 200
		}
		page, err := app.ListActivity(admin, filter)
		mustAllow(t, "list activity", err)
		return page
	}
	types := func(page application.ActivityPage) []string {
		var out []string
		for _, event := range page.Events {
			out = append(out, event.EventType)
		}
		return out
	}

	_, err = app.ListActivity(as(alice.ID), application.ActivityFilter{Limit: 10})
	mustForbid(t, "someone else reads Activity", err)
	if _, err := app.ListActivity(admin, application.ActivityFilter{Window: "week", Limit: 10}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("an unknown period: %v", err)
	}

	every := list(application.ActivityFilter{})
	if every.Total != len(every.Events) || slices.Contains(types(every), "web_session.created") || !slices.Contains(types(every), "domain.updated") {
		t.Fatalf("every change: %d %v", every.Total, types(every))
	}
	if signIns := list(application.ActivityFilter{Kind: application.ActivitySignIns}); !slices.Equal(types(signIns), []string{"web_session.created"}) {
		t.Fatalf("sign-ins: %v", types(signIns))
	}
	access, requests := list(application.ActivityFilter{Kind: application.ActivityAccess}), list(application.ActivityFilter{Kind: application.ActivityRequests})
	if !slices.Contains(types(access), "membership.added") || !slices.Contains(types(access), "access_request.approved") ||
		!slices.Contains(types(requests), "access_request.approved") || slices.Contains(types(requests), "membership.added") {
		t.Fatalf("access %v, requests %v", types(access), types(requests))
	}

	counts := every.Counts
	if counts["all"][""] != every.Total || counts["all"][application.ActivitySignIns] != 1 || counts["today"][application.ActivitySignIns] != 1 ||
		counts["7d"][""]-counts["today"][""] != 1 || counts["yesterday"][""] != 0 || counts["all"][application.ActivityAccess] != access.Total {
		t.Fatalf("counts: %v", counts)
	}
	if today := list(application.ActivityFilter{Window: "today"}); slices.Contains(types(today), "domain.updated") || today.Total != every.Total-1 {
		t.Fatalf("today: %d %v", today.Total, types(today))
	}

	byBob := list(application.ActivityFilter{Actor: "bob"})
	if !slices.Equal(types(byBob), []string{"access_request.created"}) || byBob.Counts["all"][""] != 1 {
		t.Fatalf("by bob: %v %v", types(byBob), byBob.Counts)
	}
	named := list(application.ActivityFilter{Text: "G_ACTIVITY"})
	if named.Total == 0 || named.Total >= every.Total {
		t.Fatalf("named g_activity: %d of %d", named.Total, every.Total)
	}
	for _, event := range named.Events {
		if !slices.ContainsFunc(event.Entities, func(e application.HistoryEntity) bool { return e.Name == "g_activity" }) {
			t.Fatalf("%s doesn't involve g_activity", event.EventType)
		}
	}

	first, second := list(application.ActivityFilter{Limit: 2}), list(application.ActivityFilter{Limit: 2, Offset: 2})
	if len(first.Events) != 2 || len(second.Events) != 2 || first.Events[1].UID == second.Events[0].UID || first.Total != every.Total ||
		first.Events[0].UID != every.Events[0].UID || second.Events[0].UID != every.Events[2].UID {
		t.Fatal("paging skipped or repeated a change")
	}

	recent, err := app.RecentChanges(admin, 50)
	mustAllow(t, "recent changes", err)
	if len(recent) != every.Total || recent[0].UID != every.Events[0].UID {
		t.Fatalf("recent changes: %d of %d", len(recent), every.Total)
	}
	_, err = app.RecentChanges(as(bob.ID), 5)
	mustForbid(t, "someone else reads recent changes", err)
}

// Activity's days start at midnight in time_zone, not in UTC.
func TestActivityCountsDaysInTheTimeZone(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	admin := as(bootstrapApprover(t, f))
	zone, err := time.LoadLocation("Pacific/Kiritimati")
	if err != nil {
		t.Fatal(err)
	}
	defer clock.SetZone(clock.Zone())
	clock.SetZone(zone)
	now := time.Now().In(zone)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	if now.Sub(midnight) < 2*time.Minute {
		t.Skip("too close to midnight in the zone")
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO audit_events(event_type,source,payload,occurred_at) VALUES
		('domain.updated','api','{}',$1),('service.updated','api','{}',$2)`, midnight.Add(-time.Minute), midnight.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	types := func(window string) []string {
		page, err := app.ListActivity(admin, application.ActivityFilter{Window: window, Limit: 200})
		mustAllow(t, "list activity", err)
		var out []string
		for _, event := range page.Events {
			out = append(out, event.EventType)
		}
		return out
	}
	if yesterday := types("yesterday"); !slices.Equal(yesterday, []string{"domain.updated"}) {
		t.Errorf("yesterday in the zone: %v", yesterday)
	}
	if today := types("today"); !slices.Contains(today, "service.updated") || slices.Contains(today, "domain.updated") {
		t.Errorf("today in the zone: %v", today)
	}
}

// Activity's Sign-ins, Home's recent changes and history retention name the
// same events as sign-ins.
func TestSignInsAreTheSameEverywhere(t *testing.T) {
	f := setup(t)
	kinds := change.GenericKinds()
	rows, err := f.pool.Query(context.Background(), `SELECT kind,grant_sign_in_event(kind) FROM unnest($1::text[]) kind`, kinds)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	signIns := 0
	for rows.Next() {
		var kind string
		var deleted bool
		if err := rows.Scan(&kind, &deleted); err != nil {
			t.Fatal(err)
		}
		if application.SignInEvent(kind) != deleted {
			t.Errorf("%s: a sign-in on Activity %t, to retention %t", kind, application.SignInEvent(kind), deleted)
		}
		if deleted {
			signIns++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if signIns < 10 {
		t.Errorf("%d sign-in kinds known, want at least 10", signIns)
	}
}
