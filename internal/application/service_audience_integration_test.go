package application_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpui"
)

// A service can let only the members of some groups ask for its roles. Others
// don't see it in My account and can't ask, but keep what they hold. Removing
// the last group lets everyone ask again; a retired group lets nobody in.
func TestOnlyTheServiceAudienceMayAsk(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, devID, opsID, outsiderID := f.user("ci_owner"), f.user("dev"), f.user("ops"), f.user("outsider")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "ci", DisplayName: "CI", Owners: []string{"ci_owner"}})
	mustAllow(t, "create ci", err)
	owner := as(ownerID)
	operator, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_ci_operator", Domain: "ci", DisplayName: "CI operator"})
	mustAllow(t, "role", err)
	service, err := f.app.CreateService(owner, application.CreateService{Name: "ci", Domain: "ci", DisplayName: "CI"})
	mustAllow(t, "service", err)
	_, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_ci_operator"})
	mustAllow(t, "offer", err)
	developers, oncall, team := f.group("g_developers"), f.group("g_oncall"), f.group("g_team")
	// dev is a developer directly; ops through g_team, which includes g_oncall.
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: devID, GroupID: developers})
	mustAllow(t, "dev", err)
	_, err = f.app.AddGroupGrant(admin, application.GroupGrantCommand{SourceGroupID: team, GrantedGroupID: oncall})
	mustAllow(t, "team includes oncall", err)
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: opsID, GroupID: team})
	mustAllow(t, "ops", err)
	// outsider holds the role already, with a last day.
	ends := application.Today().AddDate(0, 1, 0)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: outsiderID, RoleID: operator.ID, EndsOn: &ends})
	mustAllow(t, "outsider holds it", err)

	sees := func(userID string) (canAsk bool, roles int) {
		t.Helper()
		values, err := f.app.PersonServices(ctx, userID)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range values {
			if v.ID == service.ID {
				return v.CanAsk, len(v.Roles)
			}
		}
		t.Fatal("the service is missing")
		return false, 0
	}
	if canAsk, _ := sees(outsiderID); !canAsk {
		t.Fatal("a service without groups doesn't let everyone ask")
	}

	// Only the service's editors change it; naming a group needs no
	// authority over the group.
	add := func(ctx context.Context, group string) (application.RelationshipResult, error) {
		return f.app.AddServiceAudience(ctx, application.ServiceAudienceCommand{ServiceName: "ci", GroupName: group})
	}
	_, err = add(as(devID), "g_developers")
	mustForbid(t, "someone else limits the service", err)
	for _, group := range []string{"g_developers", "g_oncall"} {
		if result, err := add(owner, group); err != nil || result.Status != application.Added {
			t.Fatal("add", group, result, err)
		}
	}
	if result, err := add(owner, "g_oncall"); err != nil || result.Status != application.AlreadyPresent {
		t.Fatal("add again:", result, err)
	}
	if _, err = add(owner, "g_nobody"); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("unknown group:", err)
	}
	got, err := f.app.FindServiceByName(ctx, "ci")
	if err != nil || len(got.Audience) != 2 || got.Audience[0] != "g_developers" || got.Audience[1] != "g_oncall" || got.Revision <= service.Revision {
		t.Fatalf("the service: %+v %v", got, err)
	}

	for _, who := range []struct {
		id   string
		want bool
	}{{devID, true}, {opsID, true}, {outsiderID, false}} {
		if canAsk, _ := sees(who.id); canAsk != who.want {
			t.Fatalf("%s may ask: %v", who.id, canAsk)
		}
	}
	// The outsider keeps what they hold, with nothing to ask for.
	values, _ := f.app.PersonServices(ctx, outsiderID)
	for _, v := range values {
		if v.ID == service.ID && (len(v.Roles) != 1 || v.Roles[0].State != "held" || len(v.Roles[0].Durations) != 0) {
			t.Fatalf("what the outsider holds: %+v", v.Roles)
		}
	}
	if _, err = f.app.RequestServiceRole(ctx, outsiderID, service.ID, operator.ID, "1m", ""); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("someone outside the groups asked:", err)
	}
	request, err := f.app.RequestServiceRole(ctx, opsID, service.ID, operator.ID, "1m", "")
	mustAllow(t, "a member through an include asks", err)

	// Retiring a group lets nobody in through it; it never opens the
	// service to everyone.
	mustAllow(t, "retire g_developers", f.setStatus("group", developers, "retired"))
	if canAsk, _ := sees(devID); canAsk {
		t.Fatal("a retired group still lets its old members ask")
	}
	if _, err = add(owner, "g_developers"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("a retired group added:", err)
	}

	// Removing the last group lets everyone ask. Nobody loses access, and
	// what waits stays.
	for _, group := range []string{"g_developers", "g_oncall"} {
		result, err := f.app.RemoveServiceAudience(owner, application.ServiceAudienceCommand{ServiceID: service.ID, GroupName: group})
		if err != nil || result.Status != application.Removed {
			t.Fatal("remove", group, result, err)
		}
	}
	if canAsk, _ := sees(outsiderID); !canAsk {
		t.Fatal("removing every group didn't let everyone ask")
	}
	if r, err := f.app.FindAccessRequest(ctx, request.ID); err != nil || r.Status != "pending" {
		t.Fatal("the waiting request:", r.Status, err)
	}

	history, err := f.app.ListEntityHistoryPage(admin, "service", service.ID, application.Page{Limit: 10})
	mustAllow(t, "history", err)
	var summaries []string
	for _, e := range history.Values {
		summaries = append(summaries, e.Summary)
	}
	want := []string{"Let everyone ask for ci.", "Limited who may ask for ci to members of g_oncall.",
		"Limited who may ask for ci to members of g_developers and g_oncall.", "Limited who may ask for ci to members of g_developers."}
	for i, s := range want {
		if i >= len(summaries) || summaries[i] != s {
			t.Fatalf("history %d: %q, want %q", i, summaries, s)
		}
	}
	groupHistory, err := f.app.ListEntityHistoryPage(admin, "group", oncall, application.Page{Limit: 10})
	if err != nil || len(groupHistory.Values) == 0 || groupHistory.Values[0].Summary != "Let everyone ask for ci." {
		t.Fatal("the group's history doesn't show it:", err)
	}

	// At most 20 groups.
	for i := range 21 {
		name := "g_many_" + strconv.Itoa(i)
		f.group(name)
		_, err = add(owner, name)
		if i < 20 {
			mustAllow(t, name, err)
		} else if !application.IsKind(err, application.KindConflict) {
			t.Fatal("a 21st group:", err)
		}
	}
	if result, err := add(owner, "g_many_0"); err != nil || result.Status != application.AlreadyPresent {
		t.Fatal("a group already there, at the cap:", result, err)
	}

	// The Settings tab lists the groups; its editors add and remove them,
	// others only read.
	mustAllow(t, "retire g_many_0", f.setStatus("group", groupID(t, f, "g_many_0"), "retired"))
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"ci_owner": "owner-password-long", "dev": "dev-password-long"}, nil); err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cookie := func(username, password string) *http.Cookie {
		t.Helper()
		session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: username, Password: password})
		mustAllow(t, "sign in as "+username, err)
		return &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	}
	ownerCookie := cookie("ci_owner", "owner-password-long")
	page := uiCall(t, handler, http.MethodGet, "/services/ci/settings", nil, ownerCookie)
	for _, want := range []string{"Only their members see it in My account", "g_many_19", "Lets nobody in", "Add a group",
		"Stop letting members of g_many_1 ask? Nobody loses access."} {
		if !strings.Contains(page.Body.String(), want) {
			t.Fatalf("the Settings tab lacks %q: status=%d %s", want, page.Code, page.Body.String())
		}
	}
	post := func(path string, form url.Values, want string) {
		t.Helper()
		form.Set("csrf_token", formValue(t, page.Body.String(), "csrf_token"))
		done := uiCall(t, handler, http.MethodPost, path, form, ownerCookie)
		if done.Code != http.StatusSeeOther || done.Header().Get("Location") != want {
			t.Fatalf("POST %s: status=%d location=%q %s", path, done.Code, done.Header().Get("Location"), done.Body.String())
		}
	}
	post("/services/ci/audience/g_many_19/remove", url.Values{}, "/services/ci/settings")
	post("/services/ci/audience/add", url.Values{"group_name": {"g_many_20"}}, "/services/ci/settings")
	got, err = f.app.FindServiceByName(ctx, "ci")
	if err != nil || len(got.Audience) != 20 || got.Audience[len(got.Audience)-1] != "g_many_9" || !slices.Contains(got.Audience, "g_many_20") || slices.Contains(got.Audience, "g_many_19") {
		t.Fatalf("after the Settings tab: %v %v", got.Audience, err)
	}
	if others := uiCall(t, handler, http.MethodGet, "/services/ci/settings", nil, cookie("dev", "dev-password-long")); others.Code != http.StatusOK ||
		!strings.Contains(others.Body.String(), "g_many_20") || strings.Contains(others.Body.String(), "Add a group") || strings.Contains(others.Body.String(), "/audience/") {
		t.Fatalf("someone who can't change it: status=%d %s", others.Code, others.Body.String())
	}
}
