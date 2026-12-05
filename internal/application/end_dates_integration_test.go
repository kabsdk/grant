package application_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpui"
)

func day(t time.Time) *time.Time { return &t }

func endOf(t *testing.T, f *fixture, table, column, userID, targetID string) *time.Time {
	t.Helper()
	var end *time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT ends_on FROM `+table+` WHERE user_id=$1 AND `+column+`=$2 AND ended_at IS NULL`,
		userID, targetID).Scan(&end); err != nil {
		t.Fatal(err)
	}
	return end
}

func sameDay(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

func TestLimitEndKeepsTheDayOrTakesTheMonthsLast(t *testing.T) {
	for _, c := range []struct{ limit, from, want string }{
		{"1w", "2026-12-28", "2027-01-04"}, {"1m", "2026-01-31", "2026-02-28"}, {"1m", "2028-01-31", "2028-02-29"},
		{"3m", "2026-11-30", "2027-02-28"}, {"6m", "2026-08-31", "2027-02-28"}, {"1y", "2028-02-29", "2029-02-28"}, {"1y", "2026-12-04", "2027-12-04"},
	} {
		from, _ := time.Parse(time.DateOnly, c.from)
		if got := application.LimitEnd(c.limit, from).Format(time.DateOnly); got != c.want {
			t.Errorf("%s from %s: %s, want %s", c.limit, c.from, got, c.want)
		}
	}
}

// A time limit bounds direct members and requests; ends are changed within it.
func TestTimeLimitsBoundDirectAccess(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	today := application.Today()
	alice, bob, carol, svc := f.user("alice"), f.user("bob"), f.user("carol"), ""
	if account, err := f.app.CreateUser(ctx, application.CreateUser{Username: "svc_ends", DisplayName: "Service", Kind: "service"}); err != nil {
		t.Fatal(err)
	} else {
		svc = account.ID
	}
	limited, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_limited", DisplayName: "Limited",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1, TimeLimit: "1m"}})
	mustAllow(t, "create limited", err)
	if limited.TimeLimit != "1m" {
		t.Fatalf("time limit: %q", limited.TimeLimit)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_wrong", DisplayName: "Wrong",
		Requests: &application.RequestSettings{ApprovalsRequired: 1, TimeLimit: "2w"}}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("an unknown time limit: %v", err)
	}
	open := f.group("g_open")

	_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: limited.ID})
	mustAllow(t, "add alice for the limit", err)
	if end := endOf(t, f, "user_group_memberships", "group_id", alice, limited.ID); !sameDay(end, day(application.LimitEnd("1m", today))) {
		t.Fatalf("alice ends %v", end)
	}
	for _, wrong := range []time.Time{today, today.AddDate(0, 0, -3), application.LimitEnd("1m", today).AddDate(0, 0, 1)} {
		if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: bob, GroupID: limited.ID, EndsOn: &wrong}); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("bob until %s: %v", wrong.Format(time.DateOnly), err)
		}
	}
	_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: bob, GroupID: limited.ID, EndsOn: day(today.AddDate(0, 0, 5))})
	mustAllow(t, "add bob for five days", err)
	_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: carol, GroupID: open})
	mustAllow(t, "add carol with no end", err)
	if end := endOf(t, f, "user_group_memberships", "group_id", carol, open); end != nil {
		t.Fatalf("carol ends %v", end)
	}
	_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: svc, GroupID: open, EndsOn: day(today.AddDate(2, 0, 0))})
	mustAllow(t, "add the service account for two years", err)

	// Changing an end: within the limit, and never to no end while there is one.
	before := len(f.recorder.Snapshot())
	changed, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: alice, Kind: "group", TargetID: limited.ID, EndsOn: day(today.AddDate(0, 0, 3))})
	mustAllow(t, "move alice's end", err)
	if !changed {
		t.Fatal("alice's end didn't change")
	}
	if changed, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: alice, Kind: "group", TargetID: limited.ID, EndsOn: day(today.AddDate(0, 0, 3))}); err != nil || changed {
		t.Fatalf("the same end again: %v %v", changed, err)
	}
	if _, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: alice, Kind: "group", TargetID: limited.ID}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("no end on a limited group: %v", err)
	}
	if _, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: carol, Kind: "group", TargetID: limited.ID, EndsOn: day(today.AddDate(0, 0, 3))}); !application.IsKind(err, application.KindNotFound) {
		t.Fatalf("an end for a non-member: %v", err)
	}
	_, err = f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: carol, Kind: "group", TargetID: open, EndsOn: day(today.AddDate(0, 2, 0))})
	mustAllow(t, "give carol an end", err)
	_, err = f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: carol, Kind: "group", TargetID: open})
	mustAllow(t, "take carol's end away", err)
	var kinds []string
	for _, event := range f.recorder.Snapshot()[before:] {
		kinds = append(kinds, event.Kind())
	}
	if !slices.Equal(kinds, []string{"membership.end_changed", "membership.end_changed", "membership.end_changed"}) {
		t.Fatalf("events: %v", kinds)
	}
	if data := f.recorder.Snapshot()[before].(change.GenericEvent).Data; data["previous"] != application.LimitEnd("1m", today).Format(time.DateOnly) ||
		data["ends_on"] != today.AddDate(0, 0, 3).Format(time.DateOnly) || data["user_id"] != alice || data["group_id"] != limited.ID {
		t.Fatalf("end change: %v", data)
	}

	// A new, shorter limit moves longer ends to it; a longer one moves none.
	over, err := f.app.AccountsOverLimit(ctx, "group", open, "1w")
	mustAllow(t, "count over a week", err)
	if over.Accounts != 2 || over.ServiceCount != 1 || !slices.Equal(over.Services, []string{"svc_ends"}) {
		t.Fatalf("over a week: %+v", over)
	}
	week := "1w"
	before = len(f.recorder.Snapshot())
	_, err = f.app.PatchGroup(ctx, application.GroupPatch{ID: open, TimeLimit: &week, ExpectedRevision: revisionOf(t, f, "groups", open)})
	mustAllow(t, "limit g_open to a week", err)
	for _, user := range []string{carol, svc} {
		if end := endOf(t, f, "user_group_memberships", "group_id", user, open); !sameDay(end, day(application.LimitEnd("1w", today))) {
			t.Fatalf("after the limit, %s ends %v", user, end)
		}
	}
	kinds = nil
	for _, event := range f.recorder.Snapshot()[before:] {
		kinds = append(kinds, event.Kind())
		if generic, ok := event.(change.GenericEvent); ok && generic.EventKind == "membership.end_changed" && generic.Data["because"] != "time_limit" {
			t.Fatalf("shortened without saying why: %v", generic.Data)
		}
	}
	if !slices.Equal(kinds, []string{"group.updated", "time_limit.changed", "membership.end_changed", "membership.end_changed"}) {
		t.Fatalf("events: %v", kinds)
	}
	year := "1y"
	_, err = f.app.PatchGroup(ctx, application.GroupPatch{ID: open, TimeLimit: &year, ExpectedRevision: revisionOf(t, f, "groups", open)})
	mustAllow(t, "a longer limit", err)
	if end := endOf(t, f, "user_group_memberships", "group_id", carol, open); !sameDay(end, day(application.LimitEnd("1w", today))) {
		t.Fatalf("a longer limit moved carol to %v", end)
	}

	// A request takes the limit from its approval; a requests-only group's end
	// moves later only through a request.
	approver := bootstrapApprover(t, f)
	f.requestsOnly("group", limited.ID, 1)
	request := requestAccess(t, f.app, carol, "carol", "group", "g_limited")
	_, _, err = f.app.DecideAccessRequest(as(approver), application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: approver, Decision: "approve"})
	mustAllow(t, "approve carol", err)
	if end := endOf(t, f, "user_group_memberships", "group_id", carol, limited.ID); !sameDay(end, day(application.LimitEnd("1m", today))) {
		t.Fatalf("approved carol ends %v", end)
	}
	if _, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: alice, Kind: "group", TargetID: limited.ID, EndsOn: day(today.AddDate(0, 0, 9))}); !application.IsKind(err, application.KindGoverned) {
		t.Fatalf("a later end on a requests-only group: %v", err)
	}
	_, err = f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: alice, Kind: "group", TargetID: limited.ID, EndsOn: day(today.AddDate(0, 0, 1))})
	mustAllow(t, "an earlier end on a requests-only group", err)

	// Roles work the same way.
	role, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_limited", DisplayName: "Limited role",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1, TimeLimit: "3m"}})
	mustAllow(t, "create role", err)
	_, err = f.app.AssignRoleToUserByName(ctx, application.UserRoleNameCommand{Username: "bob", RoleName: "r_limited"})
	mustAllow(t, "assign bob", err)
	if end := endOf(t, f, "user_role_assignments", "role_id", bob, role.ID); !sameDay(end, day(application.LimitEnd("3m", today))) {
		t.Fatalf("bob's role ends %v", end)
	}
	_, err = f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: bob, Kind: "role", TargetID: role.ID, EndsOn: day(today.AddDate(0, 1, 0))})
	mustAllow(t, "move bob's role end", err)
	if _, err := f.app.SetAccessEnd(ctx, application.AccessEnd{UserID: bob, Kind: "domain", TargetID: role.ID}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("an unknown kind: %v", err)
	}
}

// Grant ends access after its last day and says so in history.
func TestExpiredAccessEnds(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	alice, bob := f.user("alice"), f.user("bob")
	group, role := f.group("g_short"), f.role("r_short")
	soon := day(application.Today().AddDate(0, 0, 2))
	for _, add := range []func() error{
		func() error {
			_, err := app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: group, EndsOn: soon})
			return err
		},
		func() error {
			_, err := app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: bob, GroupID: group, EndsOn: soon})
			return err
		},
		func() error {
			_, err := app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: alice, RoleID: role, EndsOn: soon})
			return err
		},
	} {
		mustAllow(t, "give access", add())
	}
	if n, err := app.EndExpiredAccess(ctx); err != nil || n != 0 {
		t.Fatalf("nothing has passed yet: %d %v", n, err)
	}
	// Alice's last days were yesterday; bob's is today, so he keeps it.
	yesterday := application.Today().AddDate(0, 0, -1)
	if _, err := f.pool.Exec(ctx, `UPDATE user_group_memberships SET ends_on=$1 WHERE user_id=$2;
		`, yesterday, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE user_role_assignments SET ends_on=$1 WHERE user_id=$2`, yesterday, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE user_group_memberships SET ends_on=$1 WHERE user_id=$2`, application.Today(), bob); err != nil {
		t.Fatal(err)
	}
	if n, err := app.EndExpiredAccess(ctx); err != nil || n != 2 {
		t.Fatalf("ended %d: %v", n, err)
	}
	var left int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM user_group_memberships WHERE ended_at IS NULL AND group_id=$1`, group).Scan(&left); err != nil || left != 1 {
		t.Fatalf("members left: %d %v", left, err)
	}
	history, err := app.ListEntityHistoryPage(ctx, "user", alice, application.Page{Limit: 20})
	mustAllow(t, "alice's history", err)
	var summaries []string
	for _, event := range history.Values {
		summaries = append(summaries, event.Summary)
	}
	text := strings.Join(summaries, "\n")
	want := yesterday.Format(time.DateOnly)
	if !strings.Contains(text, "Ended g_short for alice; it ran until "+want+".") || !strings.Contains(text, "Ended r_short for alice; it ran until "+want+".") ||
		!strings.Contains(text, "Added alice to g_short until "+soon.Format(time.DateOnly)+".") {
		t.Fatalf("history:\n%s", text)
	}
	if n, err := app.EndExpiredAccess(ctx); err != nil || n != 0 {
		t.Fatalf("a second run ended %d: %v", n, err)
	}
}

// Through another group or role, a group lasts as long as that does: the
// latest end decides, and only ends that aren't kept longer count as ending.
func TestTheLatestWayDecidesWhenAccessEnds(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	today := application.Today()
	alice, bob := f.user("alice"), f.user("bob")
	inner, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_inner", DisplayName: "Inner",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1, TimeLimit: "1w"}})
	mustAllow(t, "create inner", err)
	outer := f.group("g_outer")
	role := f.role("r_outer")
	_, err = f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: outer, GrantedGroupID: inner.ID})
	mustAllow(t, "outer includes inner", err)
	_, err = f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: role, GrantedGroupID: inner.ID})
	mustAllow(t, "the role gives inner", err)
	for _, user := range []string{alice, bob} {
		_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: user, GroupID: inner.ID})
		mustAllow(t, "add to inner", err)
	}
	_, err = f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: outer})
	mustAllow(t, "alice in outer", err)
	_, err = f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: bob, RoleID: role, EndsOn: day(today.AddDate(0, 0, 3))})
	mustAllow(t, "bob's role for three days", err)
	week := application.LimitEnd("1w", today)

	all, err := f.app.GroupHolders(ctx, inner.ID, application.HolderFilter{Limit: 10})
	mustAllow(t, "inner's holders", err)
	if all.Total != 2 || all.Direct != 2 {
		t.Fatalf("holders: %+v", all)
	}
	for _, h := range all.Rows {
		switch h.Username {
		case "alice": // Through g_outer, with no end.
			if h.Direct() || h.EndsOn != nil || h.Path[1] != "g_outer" {
				t.Fatalf("alice: %+v", h)
			}
		case "bob": // Directly for a week beats the role's three days.
			if !h.Direct() || !sameDay(h.EndsOn, &week) {
				t.Fatalf("bob: %+v", h)
			}
		}
	}
	direct, err := f.app.GroupHolders(ctx, inner.ID, application.HolderFilter{Direct: true, Limit: 10})
	mustAllow(t, "inner's direct members", err)
	if len(direct.Rows) != 2 || !direct.Rows[0].Direct() || !sameDay(direct.Rows[0].EndsOn, &week) {
		t.Fatalf("direct: %+v", direct.Rows)
	}

	access, err := f.app.UserGroupAccess(ctx, alice, "")
	mustAllow(t, "alice's groups", err)
	var names []string
	for _, g := range access {
		names = append(names, g.Name)
	}
	if !slices.Equal(names, []string{"g_iam_user", "g_inner", "g_outer"}) {
		t.Fatalf("alice's groups: %v", names)
	}
	if g := access[1]; len(g.Ways) != 2 || g.EndsOn() != nil || g.Ways[0].Path[1] != "g_outer" || !sameDay(g.Ways[1].EndsOn, &week) || g.Ways[1].GivenAt == nil {
		t.Fatalf("alice's g_inner: %+v", g)
	}
	if g := access[0]; !g.Ways[0].Everyone || g.EndsOn() != nil {
		t.Fatalf("alice's g_iam_user: %+v", g)
	}

	// Alice keeps g_inner through g_outer; bob loses it in a week.
	ending, err := f.app.EndingSoon(ctx, today.AddDate(0, 0, 30))
	mustAllow(t, "ending soon", err)
	got := map[string]int{}
	for _, e := range ending {
		got[e.Name] = e.Accounts
	}
	if len(got) != 2 || got["g_inner"] != 1 || got["r_outer"] != 1 || ending[0].Name != "r_outer" {
		t.Fatalf("ending: %+v", ending)
	}

	givers, err := f.app.LongerGivers(ctx, inner.ID, "1w")
	mustAllow(t, "longer givers", err)
	if len(givers) != 2 || givers[0].Name != "r_outer" || givers[1].Name != "g_outer" {
		t.Fatalf("givers: %+v", givers)
	}
}

// flashOf is the message an action leaves for the next page.
func flashOf(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "grant_flash" && cookie.Value != "" {
			message, err := base64.RawURLEncoding.DecodeString(cookie.Value)
			if err != nil {
				t.Fatal(err)
			}
			return string(message)
		}
	}
	return ""
}

// The pages that give access for a while, change its end, and shorten it
// for a new time limit, as a root owner uses them.
func TestEndsInTheUI(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cli := change.WithSource(ctx, "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	if err := f.app.ConfigureAdministratorPassword(ctx, "correctly-long-local-admin-secret", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "correctly-long-local-admin-secret"})
	if err != nil {
		t.Fatal(err)
	}
	ui, err := httpui.New(f.app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	carol, bob, g := f.user("carol"), f.user("bob"), f.group("g_ends")
	today := application.Today()
	week, month := application.LimitEnd("1w", today), application.LimitEnd("1m", today)
	csrf := formValue(t, uiCall(t, ui, http.MethodGet, "/groups/"+g+"/members", nil, cookie).Body.String(), "csrf_token")
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		values.Set("csrf_token", csrf)
		return uiCall(t, ui, http.MethodPost, path, values, cookie)
	}

	added := post("/groups/"+g+"/memberships/add", url.Values{"username": {"carol"}, "how_long": {"1w"}})
	if added.Code != http.StatusSeeOther || flashOf(t, added) != "Added carol until "+week.Format(time.DateOnly)+"." {
		t.Fatalf("add for a week: %d %q", added.Code, flashOf(t, added))
	}
	if end := endOf(t, f, "user_group_memberships", "group_id", carol, g); !sameDay(end, &week) {
		t.Fatalf("carol ends %v", end)
	}
	members := uiCall(t, ui, http.MethodGet, "/groups/"+g+"/members", nil, cookie).Body.String()
	if !strings.Contains(members, week.Format(time.DateOnly)) || !strings.Contains(members, `href="/groups/g_ends/members/carol/end"`) {
		t.Fatalf("members show no end to change: %s", members)
	}
	page := uiCall(t, ui, http.MethodGet, "/groups/g_ends/members/carol/end?next=/users/carol/access", nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "directly until "+week.Format(time.DateOnly)) {
		t.Fatalf("change-end page: %d %s", page.Code, page.Body.String())
	}
	changed := post("/groups/g_ends/members/carol/end", url.Values{"how_long": {"none"}, "next": {"/users/carol/access"}})
	if changed.Code != http.StatusSeeOther || changed.Header().Get("Location") != "/users/carol/access" ||
		flashOf(t, changed) != "carol has g_ends with no end now." {
		t.Fatalf("no end: %d %s %q", changed.Code, changed.Header().Get("Location"), flashOf(t, changed))
	}
	if end := endOf(t, f, "user_group_memberships", "group_id", carol, g); end != nil {
		t.Fatalf("carol still ends %v", end)
	}
	if added := post("/groups/"+g+"/memberships/add", url.Values{"username": {"bob"}, "how_long": {""}}); flashOf(t, added) != "Added bob, with no end." {
		t.Fatalf("add with no end: %q", flashOf(t, added))
	}

	edit := url.Values{"name": {"g_ends"}, "display_name": {"g_ends"}, "requestable": {"true"}, "direct_add": {"true"},
		"approvals_required": {"1"}, "time_limit": {"1m"}, "revision": {strconv.FormatInt(revisionOf(t, f, "groups", g), 10)}}
	asked := post("/groups/"+g+"/edit", edit)
	if body := asked.Body.String(); asked.Code != http.StatusOK || !strings.Contains(body, "Shorten access for 2 accounts?") ||
		!strings.Contains(body, `name="shorten" value="yes"`) || !strings.Contains(body, month.Format(time.DateOnly)) ||
		!strings.Contains(body, "A longer limit later won't move their ends back.") {
		t.Fatalf("shorten page: %d %s", asked.Code, body)
	}
	if limit, err := f.app.GetGroup(ctx, g); err != nil || limit.TimeLimit != "" {
		t.Fatalf("the question saved the limit: %+v %v", limit, err)
	}
	edit.Set("shorten", "yes")
	saved := post("/groups/"+g+"/edit", edit)
	if want := "Saved. 2 accounts now have it until " + month.Format(time.DateOnly) + "."; saved.Code != http.StatusSeeOther || flashOf(t, saved) != want {
		t.Fatalf("shorten: %d %q", saved.Code, flashOf(t, saved))
	}
	for _, id := range []string{carol, bob} {
		if end := endOf(t, f, "user_group_memberships", "group_id", id, g); !sameDay(end, &month) {
			t.Fatalf("%s ends %v after the shorter limit", id, end)
		}
	}

	if moved := post("/groups/g_ends/members/carol/end", url.Values{"how_long": {"1w"}}); moved.Code != http.StatusSeeOther {
		t.Fatalf("a week for carol: %d %s", moved.Code, moved.Body.String())
	}
	// Home shows root owners the directory sync too, which needs its settings.
	if err := f.app.ConfigureLDAPReconciler(ctx, 5*time.Minute, "ldaps://directory.example", "ou=groups,dc=example"); err != nil {
		t.Fatal(err)
	}
	if home := uiCall(t, ui, http.MethodGet, "/", nil, cookie).Body.String(); !strings.Contains(home, "Ending within 30 days") ||
		!strings.Contains(home, `href="/groups/g_ends/members"`) {
		t.Fatalf("home shows nothing ending: %s", home)
	}
}
