package application_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpui"
)

// Every Management page opens for a root owner, with something on it. Someone
// with no rights reads what everyone may read and is refused the rest.
func TestEveryManagementPageOpens(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, patID := f.user("ci_owner"), f.user("pat")
	f.user("plain")
	domain, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "ci", DisplayName: "CI", Owners: []string{"ci_owner"}})
	mustAllow(t, "domain", err)
	owner := as(ownerID)
	operator, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_ci_operator", Domain: "ci", DisplayName: "CI operator"})
	mustAllow(t, "role", err)
	viewer, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_ci_viewer", Domain: "ci", DisplayName: "CI viewer"})
	mustAllow(t, "viewer", err)
	_, err = f.app.CreateRole(owner, application.CreateRole{Name: "r_ci_helper", Domain: "ci", DisplayName: "CI helper"})
	mustAllow(t, "helper", err)
	_, err = f.app.CreateGroup(owner, application.CreateGroup{Name: "g_ci_team", Domain: "ci", DisplayName: "CI team"})
	mustAllow(t, "group", err)
	team := groupID(t, f, "g_ci_team")
	_, err = f.app.AddRoleGroupGrant(owner, application.RoleGroupGrantCommand{SourceRoleID: operator.ID, GrantedGroupID: team})
	mustAllow(t, "the role gives the group", err)
	service, err := f.app.CreateService(owner, application.CreateService{Name: "ci", Domain: "ci", DisplayName: "CI"})
	mustAllow(t, "service", err)
	for _, role := range []string{"r_ci_operator", "r_ci_viewer"} {
		_, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: role})
		mustAllow(t, "offer "+role, err)
	}
	_, err = f.app.AddServiceAudience(owner, application.ServiceAudienceCommand{ServiceName: "ci", GroupName: "g_iam_user"})
	mustAllow(t, "audience", err)
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "ci", Role: "r_ci_helper", Actions: []string{application.ActionManageMembers}})
	mustAllow(t, "delegation", err)
	ends := application.Today().AddDate(0, 1, 0)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: patID, RoleID: operator.ID, EndsOn: &ends})
	mustAllow(t, "pat holds the role", err)
	_, err = f.app.CreateUser(admin, application.CreateUser{Username: "ci_bot", DisplayName: "CI bot", Kind: application.UserKindService, Domain: "ci"})
	mustAllow(t, "service account", err)
	request, err := f.app.RequestServiceRole(ctx, patID, service.ID, viewer.ID, "1m", "")
	mustAllow(t, "pat asks", err)

	adminPassword := "correctly-long-local-admin-secret"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	root, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	mustAllow(t, "administrator", err)
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"plain": "plain-password-long", "ci_owner": "owner-password-long"}, nil); err != nil {
		t.Fatal(err)
	}
	plain, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "plain", Password: "plain-password-long"})
	mustAllow(t, "plain signs in", err)
	// A new database has the sync's state row; the fixture empties it.
	if _, err := f.pool.Exec(ctx, `INSERT INTO ldap_reconciler_state(singleton) VALUES(true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{})
	if err != nil {
		t.Fatal(err)
	}
	cookie := func(token string) *http.Cookie { return &http.Cookie{Name: "grant_session", Value: token, Path: "/"} }

	d := "/domains/" + domain.ID
	readable := []string{"/", "/people", "/service-accounts", "/users/pat", "/users/pat/access", "/users/pat/access?view=every",
		"/users/pat/history", "/users/ci_bot", "/users/ci_bot/password",
		"/users/administrator", "/users/administrator/history",
		"/domains", d, d + "/groups", d + "/roles", d + "/accounts", d + "/services", d + "/subdomains", d + "/owners",
		d + "/delegations", d + "/history",
		"/groups", "/groups/g_ci_team", "/groups/g_ci_team/members", "/groups/g_ci_team/access", "/groups/g_ci_team/history",
		"/groups/g_ci_team/settings", "/groups/g_iam_user",
		"/roles", "/roles/r_ci_operator", "/roles/r_ci_operator/members", "/roles/r_ci_operator/access",
		"/roles/r_ci_operator/history", "/roles/r_ci_operator/settings",
		"/services", "/services/ci", "/services/ci/roles", "/services/ci/history", "/services/ci/settings",
		"/search?q=ci", "/requests", "/requests?view=all", "/requests/new"}
	// A request shows only to those it concerns.
	private := []string{"/requests/" + request.ID, "/requests/" + request.ID + "/history"}
	managing := []string{"/users/new", "/users/pat/edit", "/users/pat/status?to=disabled", "/users/ci_bot/tokens/new",
		"/users/ci_bot/password/change", "/domains/new", d + "/edit", d + "/status", d + "/delegations/new",
		"/groups/new", "/groups/g_ci_team/edit", "/groups/g_ci_team/status?to=retired", "/roles/new", "/roles/r_ci_operator/edit",
		"/roles/r_ci_operator/status?to=disabled", "/roles/r_ci_operator/members/pat/end", "/services/new", "/services/ci/edit",
		"/activity", "/activity?window=today&kind=access", "/settings/password-rules", "/operations/ldap",
		"/operations/ldap/explorer"}

	for _, path := range slices.Concat(readable, private, managing, []string{"/users/pat/settings", "/users/pat/password"}) {
		page := uiCall(t, handler, http.MethodGet, path, nil, cookie(root.Token))
		if body := page.Body.String(); page.Code != http.StatusOK || !strings.Contains(body, "</html>") || strings.Contains(body, "Request failed") {
			t.Errorf("a root owner opens %s: status=%d %s", path, page.Code, errorText(body))
		}
	}
	for _, path := range readable {
		if page := uiCall(t, handler, http.MethodGet, path, nil, cookie(plain.Token)); page.Code != http.StatusOK {
			t.Errorf("someone with no rights reads %s: status=%d %.300s", path, page.Code, page.Body.String())
		}
	}
	// A person's settings show what only those who manage people may read,
	// and their password and tokens what only they act on, so anyone else is
	// sent to the person's page.
	for _, path := range []string{"/users/pat/settings", "/users/pat/password"} {
		if page := uiCall(t, handler, http.MethodGet, path, nil, cookie(plain.Token)); page.Code != http.StatusSeeOther || page.Header().Get("Location") != "/users/pat" {
			t.Errorf("someone with no rights opens %s: status=%d location=%q", path, page.Code, page.Header().Get("Location"))
		}
	}
	for _, path := range private {
		if page := uiCall(t, handler, http.MethodGet, path, nil, cookie(plain.Token)); page.Code != http.StatusNotFound {
			t.Errorf("someone a request doesn't concern opens %s: status=%d, want 404", path, page.Code)
		}
	}
	for _, path := range managing {
		if page := uiCall(t, handler, http.MethodGet, path, nil, cookie(plain.Token)); page.Code != http.StatusForbidden {
			t.Errorf("someone with no rights opens %s: status=%d, want 403", path, page.Code)
		}
	}
	// The sync page's buttons refuse them too, without showing the page.
	csrf := formValue(t, uiCall(t, handler, http.MethodGet, "/", nil, cookie(plain.Token)).Body.String(), "csrf_token")
	for _, path := range []string{"/operations/ldap/now", "/operations/ldap/start"} {
		page := uiCall(t, handler, http.MethodPost, path, url.Values{"csrf_token": {csrf}, "entries": {"0"}}, cookie(plain.Token))
		if page.Code != http.StatusForbidden || strings.Contains(page.Body.String(), "<dt>Server</dt>") {
			t.Errorf("someone with no rights presses %s: status=%d, want 403 without the sync page", path, page.Code)
		}
	}
	// A domain's owner edits it and delegates in it.
	domainOwner, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "ci_owner", Password: "owner-password-long"})
	mustAllow(t, "the owner signs in", err)
	for _, path := range []string{d + "/edit", d + "/delegations/new", "/groups/g_ci_team/edit", "/services/ci/edit"} {
		if page := uiCall(t, handler, http.MethodGet, path, nil, cookie(domainOwner.Token)); page.Code != http.StatusOK {
			t.Errorf("the domain's owner opens %s: status=%d", path, page.Code)
		}
	}
	// Signed out, every page sends people to sign in.
	for _, path := range []string{"/", "/people", "/activity", "/users/pat"} {
		if page := uiCall(t, handler, http.MethodGet, path, nil); page.Code != http.StatusSeeOther || !strings.HasPrefix(page.Header().Get("Location"), "/login") {
			t.Errorf("signed out, %s: status=%d location=%q", path, page.Code, page.Header().Get("Location"))
		}
	}
}

// errorText is the message of an error page.
func errorText(body string) string {
	if i := strings.Index(body, "<main"); i >= 0 {
		body = body[i:]
	}
	if len(body) > 600 {
		body = body[:600]
	}
	return body
}
