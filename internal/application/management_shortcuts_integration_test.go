package application_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/clock"
	"grant/internal/httpui"
)

// shortcutsLab is a Management with a root owner, an onboarder who manages
// people, a domain owner, and people without rights, each signed in.
type shortcutsLab struct {
	f        *fixture
	handler  http.Handler
	sessions map[string]string
	adminID  string
}

func newShortcutsLab(t *testing.T) *shortcutsLab {
	t.Helper()
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	onboarderID := f.user("onboarder")
	f.user("ci_owner")
	f.user("plain")
	f.user("pat")
	guardedID := f.user("guarded")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "ci", DisplayName: "CI", Owners: []string{"ci_owner"}})
	mustAllow(t, "create ci", err)
	role, err := f.app.CreateRole(admin, application.CreateRole{Name: "r_onboarder", DisplayName: "Onboarder"})
	mustAllow(t, "create r_onboarder", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_onboarder", Actions: []string{application.ActionManageUsers}})
	mustAllow(t, "delegate", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: onboarderID, RoleID: role.ID})
	mustAllow(t, "assign r_onboarder", err)
	guards := f.group("g_guarded")
	_, err = f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: guardedID, GroupID: guards})
	mustAllow(t, "add guarded", err)
	turnResetOff(t, f, guards)

	adminPassword := "correctly-long-local-admin-secret"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	root, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	mustAllow(t, "the root owner signs in", err)
	passwords := fakeLDAPPasswordVerifier{"plain": "plain-password-long", "onboarder": "onboarder-password-long", "pat": "pat-password-long"}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, passwords, nil); err != nil {
		t.Fatal(err)
	}
	// A new database has the sync's state row; the fixture empties it.
	if _, err := f.pool.Exec(ctx, `INSERT INTO ldap_reconciler_state(singleton) VALUES(true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	lab := &shortcutsLab{f: f, sessions: map[string]string{"root": root.Token}, adminID: adminID}
	for name, password := range passwords {
		session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: name, Password: password})
		mustAllow(t, name+" signs in", err)
		lab.sessions[name] = session.Token
	}
	if lab.handler, err = httpui.New(f.app, httpui.Config{}); err != nil {
		t.Fatal(err)
	}
	return lab
}

func (l *shortcutsLab) call(t *testing.T, who, method, path string, form url.Values) (int, string, string) {
	t.Helper()
	cookie := &http.Cookie{Name: "grant_session", Value: l.sessions[who], Path: "/"}
	if form != nil {
		home := uiCall(t, l.handler, http.MethodGet, "/", nil, cookie)
		if home.Code != http.StatusOK {
			t.Fatalf("%s opens /: status=%d %s", who, home.Code, errorText(home.Body.String()))
		}
		form.Set("csrf_token", formValue(t, home.Body.String(), "csrf_token"))
	}
	page := uiCall(t, l.handler, method, path, form, cookie)
	if page.Code >= 500 {
		t.Errorf("%s %s %s: status=%d %s", who, method, path, page.Code, errorText(page.Body.String()))
	}
	return page.Code, page.Body.String(), page.Header().Get("Location")
}

func (l *shortcutsLab) get(t *testing.T, who, path string) string {
	t.Helper()
	status, body, _ := l.call(t, who, http.MethodGet, path, nil)
	if status != http.StatusOK {
		t.Fatalf("%s opens %s: status=%d %s", who, path, status, errorText(body))
	}
	return body
}

// Search answers lead to what comes next: a request filled in, the request
// already waiting, or the person's page when their account is off. Actions
// come first and are found by the words of their buttons.
func TestSearchLeadsToWhatComesNext(t *testing.T) {
	l := newShortcutsLab(t)
	admin := as(l.adminID)
	for _, name := range []string{"r_wiki", "r_docs"} {
		_, err := l.f.app.CreateRole(admin, application.CreateRole{Name: name, DisplayName: name, Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1}})
		mustAllow(t, "create "+name, err)
	}
	patID := userID(t, l.f, "pat")
	request, _, err := l.f.app.CreateAccessRequest(as(patID), application.CreateAccessRequest{RequesterUserID: patID, TargetType: "role", TargetName: "r_docs", IdempotencyKey: "pat-docs", RequestHash: "pat-docs"})
	mustAllow(t, "pat asks for r_docs", err)

	for query, want := range map[string]string{
		"pat r_wiki": `href="/requests/new?subject=pat&amp;target=r_wiki"`,
		"pat r_docs": `href="/requests/` + request.ID + `"`,
	} {
		if body := l.get(t, "root", "/search?q="+url.QueryEscape(query)); !strings.Contains(body, want) {
			t.Errorf("%q leads nowhere next: %s", query, errorText(body))
		}
	}
	mustAllow(t, "disable plain", l.f.setStatus("user", userID(t, l.f, "plain"), "disabled"))
	if body := l.get(t, "root", "/search?q="+url.QueryEscape("plain r_wiki")); !strings.Contains(body, `href="/users/plain"`) {
		t.Errorf("an account that's off doesn't lead to its page: %s", errorText(body))
	}

	everything := l.get(t, "root", "/search")
	if actions, places := strings.Index(everything, `<div class="pg">Actions`), strings.Index(everything, `<div class="pg">Go to`); actions < 0 || places < actions {
		t.Errorf("Actions don't come before Go to: %d, %d", actions, places)
	}
	for query, want := range map[string]string{"new user": "Add person", "request": "Request access", "email": "Activity", "approve": "Requests waiting for me"} {
		if body := l.get(t, "root", "/search?q="+url.QueryEscape(query)); !strings.Contains(body, `<span class="pn">`+want+`</span>`) {
			t.Errorf("%q doesn't find %s", query, want)
		}
	}
	if body := l.get(t, "pat", "/search?q=email"); strings.Contains(body, `<span class="pn">Activity</span>`) {
		t.Error("someone without rights is offered Activity")
	}
}

// Pages offer what the viewer can do there and leave out the rest.
func TestPagesOfferWhatTheViewerCanDo(t *testing.T) {
	l := newShortcutsLab(t)
	admin := as(l.adminID)
	_, err := l.f.app.CreateRole(admin, application.CreateRole{Name: "r_wiki", DisplayName: "Wiki", Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1}})
	mustAllow(t, "create r_wiki", err)

	// Request access alone is a button, not a menu of one.
	body := l.get(t, "plain", "/roles/r_wiki")
	if !strings.Contains(body, `<a class="button" href="/requests/new?target=r_wiki">`) || strings.Contains(body, `<summary class="button">More`) {
		t.Errorf("a lone Request access isn't a button: %s", errorText(body))
	}

	// A new service account opens where its password and tokens are.
	status, _, location := l.call(t, "root", http.MethodPost, "/users/new", url.Values{"kind": {"service"}, "name": {"su_deploy"}, "display_name": {"Deploy"}, "domain": {"ci"}})
	if status != http.StatusSeeOther || location != "/users/su_deploy/password" {
		t.Errorf("a new service account opens at %q: status=%d", location, status)
	}

	// Someone who can act on nothing there doesn't get the Password & tokens
	// tab of a person; they do get their own.
	if body := l.get(t, "plain", "/users/pat"); strings.Contains(body, `href="/users/pat/password"`) {
		t.Error("someone without rights gets pat's Password & tokens tab")
	}
	if body := l.get(t, "pat", "/users/pat"); !strings.Contains(body, `href="/users/pat/password"`) {
		t.Error("pat doesn't get their own Password & tokens tab")
	}

	// Someone who manages people reads, once, that only a root owner manages a
	// domain owner's account, and is offered nothing that would be refused.
	body = l.get(t, "onboarder", "/users/ci_owner")
	refusal := "Only a root owner manages this account: they own a domain or hold a delegation."
	if strings.Count(body, refusal) != 1 || strings.Contains(body, `class="button primary"`) {
		t.Errorf("the onboarder on a domain owner's page: %s", errorText(body))
	}
	if body := l.get(t, "onboarder", "/users/pat"); !strings.Contains(body, `class="button primary"`) || strings.Contains(body, refusal) {
		t.Errorf("the onboarder can't edit pat: %s", errorText(body))
	}
	if status, body, _ := l.call(t, "onboarder", http.MethodGet, "/users/ci_owner/edit", nil); status != http.StatusForbidden || !strings.Contains(body, "Only a root owner manages this account") {
		t.Errorf("the onboarder opens a domain owner's edit form: status=%d", status)
	}

	// An email address they may not change stays read-only when a save fails.
	form := l.get(t, "onboarder", "/users/guarded/edit")
	fixed := "Only a root owner can change it: forgot password is off for them."
	if !strings.Contains(form, fixed) {
		t.Fatalf("the edit form doesn't say why the email is fixed: %s", errorText(form))
	}
	status, body, _ = l.call(t, "onboarder", http.MethodPost, "/users/guarded/edit", url.Values{"name": {"guarded"}, "kind": {"person"},
		"revision": {formValue(t, form, "revision")}, "display_name": {""}, "email": {"guarded@example.test"}})
	if status == http.StatusSeeOther || !strings.Contains(body, fixed) || !strings.Contains(body, " readonly>") {
		t.Errorf("after a failed save the email is no longer fixed: status=%d %s", status, errorText(body))
	}

	// Narrow time columns say the zone once, in the heading.
	patID := userID(t, l.f, "pat")
	_, _, err = l.f.app.CreateAccessRequest(as(patID), application.CreateAccessRequest{RequesterUserID: patID, TargetType: "role", TargetName: "r_wiki", IdempotencyKey: "pat-wiki", RequestHash: "pat-wiki"})
	mustAllow(t, "pat asks for r_wiki", err)
	_, err = l.f.app.CreateAPIToken(as(patID), application.CreateAPIToken{UserID: patID, Name: "laptop"})
	mustAllow(t, "pat makes a token", err)
	for path, heading := range map[string]string{"/requests?view=all": "Asked, ", "/users/pat/password": "Created, "} {
		if body := l.get(t, "pat", path); !strings.Contains(body, "<th style=\"width:150px\">"+heading+clock.ZoneName()+"</th>") {
			t.Errorf("%s doesn't name the zone in its heading: %s", path, errorText(body))
		}
	}

	// A disabled domain owner's page says each thing once: what's left of
	// their rights is in Offboarding, not again under Overview.
	mustAllow(t, "disable ci_owner", l.f.setStatus("user", userID(t, l.f, "ci_owner"), "disabled"))
	body = l.get(t, "root", "/users/ci_owner")
	for _, row := range []string{"<dt>Sessions</dt>", "<dt>API tokens</dt>", "<dt>Admin rights</dt>", "<dt>Domains owned</dt>"} {
		if strings.Count(body, row) != 1 {
			t.Errorf("the disabled owner's page has %s %d times", row, strings.Count(body, row))
		}
	}
	if strings.Contains(body, "<dt>Owns</dt>") || strings.Contains(body, "Allow for an hour") {
		t.Errorf("the disabled owner's page repeats what Offboarding says or offers a link: %s", errorText(body))
	}
}
