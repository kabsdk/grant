package application_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"grant/internal/accountconfig"
	"grant/internal/accountmail"
	"grant/internal/accounts"
	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpapi"
	"grant/internal/httpui"
)

// resetSwitch sets a group's self-service password reset as the actor.
func resetSwitch(t *testing.T, f *fixture, actor context.Context, groupID string, allowed bool) error {
	t.Helper()
	_, err := f.app.PatchGroup(actor, application.GroupPatch{ID: groupID, SelfServicePasswordReset: &allowed, ExpectedRevision: revisionOf(t, f, "groups", groupID)})
	return err
}

func turnResetOff(t *testing.T, f *fixture, groupID string) {
	t.Helper()
	mustAllow(t, "turn self-service reset off", resetSwitch(t, f, context.Background(), groupID, false))
}

func blockers(t *testing.T, f *fixture, userID string) []string {
	t.Helper()
	lines, err := f.app.PasswordResetBlockedBy(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return lines
}

// Turning self-service reset back on lets a mailbox set the password of
// every member, so it is a root owner's decision, like the password rules:
// group editors and catalog delegates see it but can't change it.
func TestOnlyRootOwnersSwitchSelfServicePasswordReset(t *testing.T) {
	f := setup(t)
	adminID, token := bootstrapWithToken(t, f)
	admin := as(adminID)
	rootOwnerID, chatOwnerID, editorID := f.user("root_owner"), f.user("chat_owner"), f.user("catalog_editor")
	_, err := f.app.AddDomainOwner(admin, "", "root_owner")
	mustAllow(t, "make a second root owner", err)
	_, err = f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create chat", err)
	group, err := f.app.CreateGroup(admin, application.CreateGroup{Name: "g_chat_admins", Domain: "chat", DisplayName: "Chat administrators"})
	mustAllow(t, "create g_chat_admins", err)
	if !group.SelfServicePasswordReset {
		t.Fatal("a new group turns self-service reset off")
	}
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_catalog", DisplayName: "Catalog"})
	mustAllow(t, "create r_catalog", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_catalog", Actions: []string{application.ActionManageCatalog}})
	mustAllow(t, "delegate the catalog", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: editorID, RoleID: roleID(t, f, "r_catalog")})
	mustAllow(t, "assign r_catalog", err)

	for name, id := range map[string]string{"the domain owner": chatOwnerID, "a catalog delegate": editorID} {
		mustForbid(t, name+" turns reset off", resetSwitch(t, f, as(id), group.ID, false))
		// The rest of the group stays theirs, and the same value is no change.
		description := "Edited by " + name
		allowed := true
		_, err := f.app.PatchGroup(as(id), application.GroupPatch{ID: group.ID, Description: &description, SelfServicePasswordReset: &allowed,
			ExpectedRevision: revisionOf(t, f, "groups", group.ID)})
		mustAllow(t, name+" edits the group", err)
	}
	before := len(f.recorder.Snapshot())
	mustAllow(t, "a root owner turns reset off", resetSwitch(t, f, as(rootOwnerID), group.ID, false))
	changed, err := f.app.GetGroup(context.Background(), group.ID)
	if err != nil || changed.SelfServicePasswordReset {
		t.Fatal("the switch did not turn off", err)
	}
	var events []string
	for _, event := range f.recorder.Snapshot()[before:] {
		events = append(events, event.Kind())
		if generic, ok := event.(change.GenericEvent); ok && generic.Kind() == "group_password_reset.changed" &&
			(generic.Data["group_id"] != group.ID || generic.Data["self_service_password_reset"] != "off") {
			t.Fatalf("audit data: %v", generic.Data)
		}
	}
	if !slices.Equal(events, []string{"group.updated", "group_password_reset.changed"}) {
		t.Fatalf("audit events: %v", events)
	}
	mustForbid(t, "the domain owner turns it back on", resetSwitch(t, f, as(chatOwnerID), group.ID, true))
	mustAllow(t, "the break-glass administrator turns it back on", resetSwitch(t, f, admin, group.ID, true))

	// The API carries it, and a non-root PATCH of another value is 403.
	api := bearerTestHandler{token: token, next: httpapi.New(f.app)}
	patched := apiCall(t, api, http.MethodPatch, "/api/v1/groups/g_chat_admins", map[string]any{"self_service_password_reset": false},
		map[string]string{"If-Match": `"group-` + itoa(revisionOf(t, f, "groups", group.ID)) + `"`, "Content-Type": "application/merge-patch+json"})
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"self_service_password_reset":false`) {
		t.Fatalf("API PATCH: %d %s", patched.Code, patched.Body.String())
	}
	role := apiCall(t, api, http.MethodPatch, "/api/v1/roles/r_catalog", map[string]any{"self_service_password_reset": false},
		map[string]string{"If-Match": `"role-` + itoa(revisionOf(t, f, "roles", roleID(t, f, "r_catalog"))) + `"`, "Content-Type": "application/merge-patch+json"})
	if role.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a role took the group setting: %d %s", role.Code, role.Body.String())
	}

	// The UI gives root owners the checkbox; the domain owner sees the
	// setting, and saving their form leaves it alone.
	if err := f.app.ConfigureSignIn(context.Background(), application.SignInLDAP, fakeLDAPPasswordVerifier{"chat_owner": "chat-owner-fixture-password",
		"root_owner": "root-owner-fixture-password"}, nil); err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false, SignInMethod: application.SignInLDAP})
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(username, password string) *http.Cookie {
		session, err := f.app.SignIn(context.Background(), application.PasswordAttempt{Username: username, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	}
	owner, root := signIn("chat_owner", "chat-owner-fixture-password"), signIn("root_owner", "root-owner-fixture-password")
	page := uiCall(t, handler, http.MethodGet, "/groups/"+group.ID+"/settings", nil, owner).Body.String()
	if !strings.Contains(page, "<dt>Password reset</dt><dd>Off for members</dd>") {
		t.Fatalf("group page: %s", page)
	}
	form := uiCall(t, handler, http.MethodGet, "/groups/"+group.ID+"/edit", nil, owner).Body.String()
	if strings.Contains(form, `name="self_service_password_reset"`) || !strings.Contains(form, "Members can't reset a forgotten password by email. Only root owners change this.") {
		t.Fatalf("the domain owner's form offers the switch: %s", form)
	}
	saved := uiCall(t, handler, http.MethodPost, "/groups/"+group.ID+"/edit", url.Values{"csrf_token": {formValue(t, form, "csrf_token")},
		"revision": {itoa(revisionOf(t, f, "groups", group.ID))}, "name": {"g_chat_admins"}, "domain": {"chat"}, "display_name": {"Chat administrators"},
		"description": {"Saved by the owner"}, "direct_add": {"true"}, "approvals_required": {"1"}}, owner)
	if saved.Code != http.StatusSeeOther {
		t.Fatalf("the domain owner's save: %d %s", saved.Code, saved.Body.String())
	}
	if g, _ := f.app.GetGroup(context.Background(), group.ID); g.SelfServicePasswordReset || g.Description != "Saved by the owner" {
		t.Fatalf("the owner's form changed the switch: %+v", g)
	}
	form = uiCall(t, handler, http.MethodGet, "/groups/"+group.ID+"/edit", nil, root).Body.String()
	if !strings.Contains(form, `name="self_service_password_reset" value="true"`) {
		t.Fatalf("the root owner's form lacks the switch: %s", form)
	}
	saved = uiCall(t, handler, http.MethodPost, "/groups/"+group.ID+"/edit", url.Values{"csrf_token": {formValue(t, form, "csrf_token")},
		"revision": {itoa(revisionOf(t, f, "groups", group.ID))}, "name": {"g_chat_admins"}, "domain": {"chat"}, "display_name": {"Chat administrators"},
		"description": {"Saved by the owner"}, "direct_add": {"true"}, "approvals_required": {"1"}, "password_reset_setting": {"shown"},
		"self_service_password_reset": {"true"}}, root)
	if g, _ := f.app.GetGroup(context.Background(), group.ID); saved.Code != http.StatusSeeOther || !g.SelfServicePasswordReset {
		t.Fatalf("the root owner's save: %d %+v", saved.Code, g)
	}
}

// Whoever has a group in LDAP is affected by its switch, exactly as LDAP
// counts membership: directly, through included groups, and through roles,
// active ones only.
func TestPasswordResetBlockersFollowLDAPMembership(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	sys := mustCreateGroup(t, f, "g_sys_admin", "System administrators")
	infra := mustCreateGroup(t, f, "g_infra_admin", "Infrastructure administrators")
	team := mustCreateGroup(t, f, "g_team", "Team")
	plain := mustCreateGroup(t, f, "g_plain", "Plain")
	mustGroupGrant(t, f.app, infra, sys)
	mustGroupGrant(t, f.app, team, infra)
	ops := f.role("r_ops")
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: ops, GrantedGroupID: infra}); err != nil {
		t.Fatal(err)
	}
	turnResetOff(t, f, sys)
	member := func(name, groupID string) string {
		id := f.user(name)
		if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: id, GroupID: groupID}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	direct, included, nested, plainID := member("direct_admin", sys), member("infra_admin", infra), member("team_member", team), member("plain_person", plain)
	holder := f.user("ops_person")
	if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: holder, RoleID: ops}); err != nil {
		t.Fatal(err)
	}
	both := member("both_ways", sys)
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: both, GroupID: infra}); err != nil {
		t.Fatal(err)
	}
	service, err := f.app.CreateUser(ctx, application.CreateUser{Username: "su_backup", DisplayName: "Backup", Kind: application.UserKindService})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: service.ID, GroupID: sys}); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		direct:     {"System administrators (g_sys_admin) — directly"},
		included:   {"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"},
		nested:     {"System administrators (g_sys_admin) — through Team (g_team)"},
		holder:     {"System administrators (g_sys_admin) — through the role r_ops"},
		both:       {"System administrators (g_sys_admin) — directly and through Infrastructure administrators (g_infra_admin)"},
		plainID:    nil,
		service.ID: nil,
	}
	check := func(when string, want map[string][]string) {
		t.Helper()
		for id, lines := range want {
			if got := blockers(t, f, id); !slices.Equal(got, lines) {
				t.Errorf("%s: %s is blocked by %q, want %q", when, id, got, lines)
			}
			// The same answer as the groups LDAP gets: the person's effective
			// groups that have the switch off.
			_, groupPaths, err := f.app.ResolveUserAccess(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			var inLDAP, blocking []string
			for _, name := range names(groupPaths) {
				if g, err := f.app.GetGroup(ctx, groupID(t, f, name)); err == nil && !g.SelfServicePasswordReset {
					inLDAP = append(inLDAP, name)
				}
			}
			for _, line := range lines {
				blocking = append(blocking, line[strings.Index(line, "(g_")+1:strings.Index(line, ")")])
			}
			if id != service.ID && !slices.Equal(inLDAP, blocking) {
				t.Errorf("%s: %s has %v in LDAP with reset off, but is blocked by %v", when, id, inLDAP, blocking)
			}
		}
	}
	check("all active", want)

	// A disabled link in the chain stops it, as it stops LDAP.
	mustAllow(t, "disable g_infra_admin", f.setStatus("group", infra, "disabled"))
	check("g_infra_admin disabled", map[string][]string{direct: want[direct], included: nil, nested: nil, holder: nil,
		both: {"System administrators (g_sys_admin) — directly"}})
	mustAllow(t, "enable g_infra_admin", f.setStatus("group", infra, "active"))
	mustAllow(t, "disable r_ops", f.setStatus("role", ops, "disabled"))
	check("r_ops disabled", map[string][]string{holder: nil, included: want[included]})
	mustAllow(t, "enable r_ops", f.setStatus("role", ops, "active"))
	if _, err := f.app.RemoveUserFromGroup(ctx, application.UserGroupCommand{UserID: direct, GroupID: sys}); err != nil {
		t.Fatal(err)
	}
	check("membership ended", map[string][]string{direct: nil})
	mustAllow(t, "disable the person", f.setStatus("user", included, "disabled"))
	check("person disabled", map[string][]string{included: nil})

	// Disabled and retired blocking groups block nobody; restoring a retired
	// group brings it back empty, but with its setting.
	mustAllow(t, "disable g_sys_admin", f.setStatus("group", sys, "disabled"))
	check("g_sys_admin disabled", map[string][]string{nested: nil, holder: nil, both: nil})
	mustAllow(t, "retire g_sys_admin", f.setStatus("group", sys, "retired"))
	check("g_sys_admin retired", map[string][]string{nested: nil, holder: nil, both: nil})
	mustAllow(t, "restore g_sys_admin", f.setStatus("group", sys, "active"))
	if g, _ := f.app.GetGroup(ctx, sys); g.SelfServicePasswordReset {
		t.Fatal("restoring forgot the setting")
	}
	check("g_sys_admin restored", map[string][]string{nested: nil, holder: nil, both: nil})

	// A group everyone gets through r_iam_user blocks everyone.
	everyone := mustCreateGroup(t, f, "g_everyone_locked", "Everyone locked")
	turnResetOff(t, f, everyone)
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: roleID(t, f, "r_iam_user"), GrantedGroupID: everyone}); err != nil {
		t.Fatal(err)
	}
	check("r_iam_user gives a blocking group", map[string][]string{plainID: {"Everyone locked (g_everyone_locked) — through the role IAM user (r_iam_user)"}, service.ID: nil})
}

func mustCreateGroup(t *testing.T, f *fixture, name, display string) string {
	t.Helper()
	group, err := f.app.CreateGroup(context.Background(), application.CreateGroup{Name: name, DisplayName: display})
	if err != nil {
		t.Fatal(err)
	}
	return group.ID
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// An emailed set-password link is exactly what turning self-service reset
// off protects against, so management refuses it and says why.
func TestEmailedResetIsRefusedForBlockedPeople(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID, token := bootstrapWithToken(t, f)
	admin := as(adminID)
	onboarding := &stubOnboarding{}
	f.app.ConfigurePersonOnboarding(onboarding)
	sys := mustCreateGroup(t, f, "g_sys_admin", "System administrators")
	infra := mustCreateGroup(t, f, "g_infra_admin", "Infrastructure administrators")
	mustGroupGrant(t, f.app, infra, sys)
	turnResetOff(t, f, sys)
	blocked, plain := f.user("blocked_admin"), f.user("plain_person")
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: blocked, GroupID: infra}); err != nil {
		t.Fatal(err)
	}

	_, err := f.app.SendPasswordReset(admin, "blocked_admin")
	if !application.IsKind(err, application.KindConflict) || !strings.Contains(err.Error(), "System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)") {
		t.Fatalf("emailed reset of a blocked person: %v", err)
	}
	mustAllow(t, "email an allowed person", func() error { _, err := f.app.SendPasswordReset(admin, "plain_person"); return err }())
	if !slices.Equal(onboarding.sent, []string{plain}) {
		t.Fatalf("links sent: %v", onboarding.sent)
	}
	api := bearerTestHandler{token: token, next: httpapi.New(f.app)}
	refused := apiCall(t, api, http.MethodPost, "/api/v1/users/blocked_admin/password-resets", nil, nil)
	if refused.Code != http.StatusConflict || !strings.Contains(refused.Body.String(), "g_sys_admin") || !strings.Contains(refused.Body.String(), "g_infra_admin") {
		t.Fatalf("API reset of a blocked person: %d %s", refused.Code, refused.Body.String())
	}
	if len(onboarding.sent) != 1 {
		t.Fatalf("a refused link was sent: %v", onboarding.sent)
	}

	// The person page says why, and offers no emailed link.
	adminPassword := "correctly-long-reset-admin-password"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	ui, err := httpui.New(f.app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	page := uiCall(t, ui, http.MethodGet, "/users/"+blocked+"/password", nil, cookie).Body.String()
	for _, want := range []string{"<dt>Forgot password</dt><dd><div>Off, because of</div>",
		"<div>System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)</div>"} {
		if !strings.Contains(page, want) {
			t.Fatalf("person page lacks %q: %s", want, page)
		}
	}
	if strings.Contains(page, "/password-reset\"") {
		t.Fatalf("the person page offers an emailed link: %s", page)
	}
	page = uiCall(t, ui, http.MethodGet, "/users/"+plain+"/password", nil, cookie).Body.String()
	if !strings.Contains(page, "<dt>Forgot password</dt><dd>Allowed</dd>") || !strings.Contains(page, "/password-reset\"") {
		t.Fatalf("allowed person page: %s", page)
	}

	// A group everyone gets also stops the welcome email of a new person.
	everyone := mustCreateGroup(t, f, "g_everyone_locked", "Everyone locked")
	turnResetOff(t, f, everyone)
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: roleID(t, f, "r_iam_user"), GrantedGroupID: everyone}); err != nil {
		t.Fatal(err)
	}
	_, err = f.app.CreateUser(admin, application.CreateUser{Username: "new_person", DisplayName: "New", Email: "new@example.test", SendPasswordLink: true})
	if !application.IsKind(err, application.KindConflict) || !strings.Contains(err.Error(), "g_everyone_locked") {
		t.Fatalf("welcome email for a blocked new person: %v", err)
	}
	if _, err := f.app.GetUserDetail(ctx, plain); err != nil {
		t.Fatal(err)
	}
	if lines := blockers(t, f, plain); len(lines) != 1 || !strings.Contains(lines[0], "r_iam_user") {
		t.Fatalf("everyone's blocker: %v", lines)
	}
}

// An administrator lets a person back in with a reset link that Grant
// shows once and never emails: from the person page and the API, with the
// rights an emailed reset needs. The break-glass administrator can make one
// for a root owner whose self-service reset is off, the way back for an only
// administrator who forgot their password.
func TestResetLinksAreShownOnceToTheAdministrator(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID, token := bootstrapWithToken(t, f)
	admin := as(adminID)
	if _, err := f.app.MakePasswordResetLink(admin, "administrator"); !application.IsKind(err, application.KindUnavailable) {
		t.Fatal("a reset link without selfservice:", err)
	}
	store, err := accountmail.NewStore(f.pool, "https://accounts.example.test")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := accounts.NewInvitationIssuer(ctx, f.pool, accountconfig.Config{Origin: "https://accounts.example.test"}, store, readyDirectory{}, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigurePersonOnboarding(issuer)
	if !f.app.ResetLinkAvailable() {
		t.Fatal("selfservice makes no reset links")
	}
	sql := func(query string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	sql(`UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`)
	ownerID, plainID, helpdeskID := f.user("only_admin"), f.user("plain_person"), f.user("helpdesk")
	_, err = f.app.AddDomainOwner(admin, "", "only_admin")
	mustAllow(t, "make only_admin a root owner", err)
	sys := mustCreateGroup(t, f, "g_sys_admin", "System administrators")
	turnResetOff(t, f, sys)
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: ownerID, GroupID: sys}); err != nil {
		t.Fatal(err)
	}
	sql(`UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, ownerID)
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_helpdesk", DisplayName: "Help desk"})
	mustAllow(t, "create r_helpdesk", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_helpdesk", Actions: []string{application.ActionManageUsers}})
	mustAllow(t, "delegate user management", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: helpdeskID, RoleID: roleID(t, f, "r_helpdesk")})
	mustAllow(t, "assign r_helpdesk", err)

	// The same rights as an emailed reset.
	_, err = f.app.MakePasswordResetLink(as(plainID), "helpdesk")
	mustForbid(t, "a person without manage_users makes a link", err)
	_, err = f.app.MakePasswordResetLink(as(helpdeskID), "only_admin")
	mustForbid(t, "the help desk makes a root owner a link", err)
	made, err := f.app.MakePasswordResetLink(as(helpdeskID), "plain_person")
	if err != nil || !strings.HasPrefix(made.Link, "https://accounts.example.test/reset-password#token=") || made.Notified {
		t.Fatalf("the help desk's link for an ordinary person: %+v %v", made, err)
	}
	if _, err := f.app.MakePasswordResetLink(admin, "administrator"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("a reset link for the break-glass administrator:", err)
	}

	// The break-glass administrator, in management.
	adminPassword := "correctly-long-reset-link-admin-password"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	ui, err := httpui.New(f.app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	page := uiCall(t, ui, http.MethodGet, "/users/"+ownerID+"/password", nil, cookie).Body.String()
	if !strings.Contains(page, `action="/users/`+ownerID+`/reset-link"`) || strings.Contains(page, "/password-reset\"") ||
		!strings.Contains(page, "make a reset link and hand it over yourself") {
		t.Fatalf("person page: %s", page)
	}
	if get := uiCall(t, ui, http.MethodGet, "/users/"+ownerID+"/reset-link", nil, cookie); get.Code == http.StatusOK {
		t.Fatal("the reset link page answers a GET")
	}
	shown := uiCall(t, ui, http.MethodPost, "/users/"+ownerID+"/reset-link", url.Values{"csrf_token": {formValue(t, page, "csrf_token")}}, cookie)
	body := shown.Body.String()
	start := strings.Index(body, "https://accounts.example.test/reset-password#token=")
	if shown.Code != http.StatusOK || start < 0 || shown.Header().Get("Cache-Control") != "no-store" || shown.Header().Get("Pragma") != "no-cache" ||
		!strings.Contains(body, "only_admin gets an email, without the link, saying you made it.") ||
		!strings.Contains(body, "Opening it doesn't confirm the email address.") {
		t.Fatalf("reset link page: %d %v %s", shown.Code, shown.Header(), body)
	}
	uiLink := body[start : start+len("https://accounts.example.test/reset-password#token=")+43]
	if forged := uiCall(t, ui, http.MethodPost, "/users/"+ownerID+"/reset-link", url.Values{"csrf_token": {"forged"}}, cookie); forged.Code != http.StatusForbidden {
		t.Fatalf("a reset link without the CSRF token: %d", forged.Code)
	}

	// The API, which replaces the earlier link.
	api := bearerTestHandler{token: token, next: httpapi.New(f.app)}
	response := apiCall(t, api, http.MethodPost, "/api/v1/users/only_admin/reset-links", nil, nil)
	var out struct {
		Type, Username, Link string
		Notified             bool
	}
	if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil || response.Code != http.StatusCreated || out.Type != "password_reset_link" ||
		out.Username != "only_admin" || !out.Notified || !strings.HasPrefix(out.Link, "https://accounts.example.test/reset-password#token=") || out.Link == uiLink ||
		response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("API reset link: %d %s %v", response.Code, response.Body.String(), err)
	}
	var live, notices int
	var leaked bool
	uiProof, apiProof := strings.TrimPrefix(uiLink, "https://accounts.example.test/reset-password#token="), strings.TrimPrefix(out.Link, "https://accounts.example.test/reset-password#token=")
	if err := f.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM account_tokens WHERE user_id=$1 AND purpose='enrollment' AND revoked_at IS NULL AND consumed_at IS NULL),
		(SELECT count(*) FROM account_mail_outbox WHERE user_id=$1 AND purpose='reset_link_notice'),
		EXISTS(SELECT 1 FROM audit_events WHERE payload::text LIKE '%'||$2||'%' OR payload::text LIKE '%'||$3||'%')
		OR EXISTS(SELECT 1 FROM account_mail_outbox WHERE convert_from(payload,'UTF8') LIKE '%'||$2||'%' OR convert_from(payload,'UTF8') LIKE '%'||$3||'%')`,
		ownerID, uiProof, apiProof).Scan(&live, &notices, &leaked); err != nil || live != 1 || notices != 2 || leaked {
		t.Fatalf("live links %d, notices %d, stored in plain text %v: %v", live, notices, leaked, err)
	}
	if refused := apiCall(t, api, http.MethodPost, "/api/v1/users/only_admin/password-resets", nil, nil); refused.Code != http.StatusConflict ||
		!strings.Contains(refused.Body.String(), "reset-links") && !strings.Contains(refused.Body.String(), "Make them a reset link") {
		t.Fatalf("emailed reset of a blocked root owner: %d %s", refused.Code, refused.Body.String())
	}

	// The person's history says who made it.
	history := apiCall(t, api, http.MethodGet, "/api/v1/users/only_admin/history", nil, nil).Body.String()
	if !strings.Contains(history, "Made a password reset link for only_admin to hand over; it was shown once and never emailed.") ||
		!strings.Contains(history, `"username":"administrator"`) {
		t.Fatalf("history: %s", history)
	}
}

// For a person whose self-service reset is off, a mailbox isn't enough to
// choose their password, so changing their address or making them a reset
// link is a root owner's: a user-management delegate does both only for
// everyone else.
func TestOnlyRootOwnersRecoverPeopleWhoseResetIsOff(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID, _ := bootstrapWithToken(t, f)
	admin := as(adminID)
	store, err := accountmail.NewStore(f.pool, "https://accounts.example.test")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := accounts.NewInvitationIssuer(ctx, f.pool, accountconfig.Config{Origin: "https://accounts.example.test"}, store, readyDirectory{}, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigurePersonOnboarding(issuer)
	if _, err := f.pool.Exec(ctx, `UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`); err != nil {
		t.Fatal(err)
	}
	blockedID, plainID, helpdeskID := f.user("ssh_person"), f.user("plain_person"), f.user("helpdesk")
	ssh := mustCreateGroup(t, f, "g_infra_ssh", "Infrastructure SSH")
	turnResetOff(t, f, ssh)
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: blockedID, GroupID: ssh}); err != nil {
		t.Fatal(err)
	}
	_, err = f.app.CreateRole(admin, application.CreateRole{Name: "r_helpdesk", DisplayName: "Help desk"})
	mustAllow(t, "create r_helpdesk", err)
	_, err = f.app.CreateDelegation(admin, application.CreateDelegation{Role: "r_helpdesk", Actions: []string{application.ActionManageUsers}})
	mustAllow(t, "delegate user management", err)
	_, err = f.app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: helpdeskID, RoleID: roleID(t, f, "r_helpdesk")})
	mustAllow(t, "assign r_helpdesk", err)
	email := func(actor context.Context, userID, to string) error {
		_, err := f.app.PatchUser(actor, application.UserPatch{ID: userID, Email: &to, ExpectedRevision: revisionOf(t, f, "users", userID)})
		return err
	}
	helpdesk := as(helpdeskID)

	mustForbid(t, "the help desk changes a reset-off person's email", email(helpdesk, blockedID, "elsewhere@example.test"))
	_, err = f.app.MakePasswordResetLink(helpdesk, "ssh_person")
	mustForbid(t, "the help desk makes a reset-off person a link", err)
	// The rest of the person stays the help desk's.
	surname := "Renamed"
	_, err = f.app.PatchUser(helpdesk, application.UserPatch{ID: blockedID, Surname: &surname, ExpectedRevision: revisionOf(t, f, "users", blockedID)})
	mustAllow(t, "the help desk edits a reset-off person's name", err)
	mustAllow(t, "the help desk changes an ordinary person's email", email(helpdesk, plainID, "plain-moved@example.test"))
	_, err = f.app.MakePasswordResetLink(helpdesk, "plain_person")
	mustAllow(t, "the help desk makes an ordinary person a link", err)

	mustAllow(t, "a root owner changes a reset-off person's email", email(admin, blockedID, "elsewhere@example.test"))
	_, err = f.app.MakePasswordResetLink(admin, "ssh_person")
	mustAllow(t, "a root owner makes a reset-off person a link", err)
}
