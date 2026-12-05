package application_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpapi"
	"grant/internal/httpui"
	"grant/internal/passwordkey"
)

func newPasswordKey(t *testing.T) *passwordkey.Key {
	t.Helper()
	raw := make([]byte, passwordkey.Size)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key, err := passwordkey.New(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// syncPassword does what the LDAP sync does once LDAP has accepted a
// service account's password, and returns that password.
func syncPassword(t *testing.T, app *application.Service, username string) string {
	t.Helper()
	ctx := context.Background()
	write, err := app.ServicePasswordToWrite(ctx, username)
	if err != nil {
		t.Fatalf("password to write for %s: %v", username, err)
	}
	if err := app.ServicePasswordWritten(ctx, write.ID); err != nil {
		t.Fatalf("record the written password of %s: %v", username, err)
	}
	return write.Password
}

func passwordState(t *testing.T, app *application.Service, username string) string {
	t.Helper()
	status, err := app.ServicePassword(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	return status.State
}

func TestServicePasswordsCanBeShownAgainByThoseAllowed(t *testing.T) {
	f := setup(t)
	f.app.ConfigureServicePasswords(newPasswordKey(t))
	adminID := bootstrapApprover(t, f)
	ownerID, onboarderID, maintainerID := f.user("matrix_owner"), f.user("onboarder"), f.user("bot_maintainer")
	_, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}})
	mustAllow(t, "create domain", err)
	owner := as(ownerID)
	// Onboarders make users everywhere, which is given at the root; bot
	// maintainers see the passwords of matrix's service accounts.
	for role, delegation := range map[string]application.CreateDelegation{
		"r_onboarder":      {Domain: "", Role: "r_onboarder", Actions: []string{application.ActionManageUsers}},
		"r_bot_maintainer": {Domain: "matrix", Role: "r_bot_maintainer", Actions: []string{application.ActionManageServicePasswords}},
	} {
		created, err := f.app.CreateRole(as(adminID), application.CreateRole{Name: role, Domain: delegation.Domain, DisplayName: role})
		mustAllow(t, "create "+role, err)
		_, err = f.app.CreateDelegation(as(adminID), delegation)
		mustAllow(t, "delegate to "+role, err)
		holder := onboarderID
		if role == "r_bot_maintainer" {
			holder = maintainerID
		}
		_, err = f.app.AssignRoleToUser(as(adminID), application.UserRoleCommand{UserID: holder, RoleID: created.ID})
		mustAllow(t, "assign "+role, err)
	}
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "matrix", Role: "r_bot_maintainer",
		Actions: []string{application.ActionManageServicePasswords}, Targets: []application.Target{{Type: "role", Name: "r_onboarder"}}})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatalf("service passwords limited to a role: %v", err)
	}

	// Creating a service account makes its first password; LDAP gets it at
	// the next sync, and only then can it be shown.
	onboarder, maintainer := as(onboarderID), as(maintainerID)
	bot, err := f.app.CreateUser(onboarder, application.CreateUser{Username: "su_bot", Domain: "matrix", DisplayName: "Bot", Kind: "service"})
	mustAllow(t, "the onboarder creates a service account", err)
	if state := passwordState(t, f.app, "su_bot"); state != application.ServicePasswordWaiting {
		t.Fatalf("new account password = %s", state)
	}
	_, err = f.app.ShowServicePassword(owner, "su_bot")
	if !application.IsKind(err, application.KindConflict) {
		t.Fatalf("show before LDAP has it: %v", err)
	}
	first := syncPassword(t, f.app, "su_bot")
	if len(first) != 43 || strings.ContainsAny(first, "+/=") {
		t.Fatalf("generated password %q is not 43 URL-safe characters", first)
	}
	if state := passwordState(t, f.app, "su_bot"); state != application.ServicePasswordCurrent {
		t.Fatalf("password after the sync = %s", state)
	}

	// Owners and the maintainers see it, as often as they like; making
	// accounts doesn't include seeing their passwords.
	for name, ctx := range map[string]context.Context{"owner": owner, "maintainer": maintainer, "maintainer again": maintainer} {
		shown, err := f.app.ShowServicePassword(ctx, "su_bot")
		if err != nil || shown.Password != first {
			t.Fatalf("%s shows %q, %v", name, shown.Password, err)
		}
	}
	_, err = f.app.ShowServicePassword(onboarder, "su_bot")
	mustForbid(t, "the onboarder shows the password", err)
	_, err = f.app.ChangeServicePassword(onboarder, "su_bot")
	mustForbid(t, "the onboarder changes the password", err)

	// A change waits for LDAP; until then the old password is the one that
	// works, and neither is shown.
	status, err := f.app.ChangeServicePassword(maintainer, "su_bot")
	if err != nil || status.State != application.ServicePasswordChanging {
		t.Fatalf("change: %+v %v", status, err)
	}
	if _, err := f.app.ChangeServicePassword(owner, "su_bot"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("a second change while one waits: %v", err)
	}
	if _, err := f.app.ShowServicePassword(owner, "su_bot"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("show while a change waits: %v", err)
	}
	second := syncPassword(t, f.app, "su_bot")
	shown, err := f.app.ShowServicePassword(owner, "su_bot")
	if second == first || err != nil || shown.Password != second {
		t.Fatalf("after the change: shown %q, %v", shown.Password, err)
	}
	var rows int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM service_passwords WHERE user_id=$1`, bot.ID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("kept rows = %d, %v; the old password should be gone", rows, err)
	}

	// Only active service accounts.
	f.user("alice")
	_, err = f.app.ShowServicePassword(context.Background(), "alice")
	if !application.IsKind(err, application.KindValidation) {
		t.Fatalf("a person's password: %v", err)
	}
	if err := f.setStatus("user", bot.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"show":   func() error { _, err := f.app.ShowServicePassword(owner, "su_bot"); return err }(),
		"change": func() error { _, err := f.app.ChangeServicePassword(owner, "su_bot"); return err }(),
	} {
		if !application.IsKind(err, application.KindImmutable) {
			t.Fatalf("%s for a disabled account: %v", name, err)
		}
	}

	// Retiring keeps the password, so a restored account gets it back when
	// the sync creates its entry again.
	if err := f.setStatus("user", bot.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("user", bot.ID, "active"); err != nil {
		t.Fatal(err)
	}
	if err := f.app.MarkServicePasswordsUnwritten(context.Background(), []string{"su_bot"}); err != nil {
		t.Fatal(err)
	}
	desired, err := f.app.LDAPDesiredState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range desired.Users {
		switch user.Username {
		case "su_bot":
			if !user.KeptPassword || !user.PasswordUnwritten {
				t.Fatalf("restored account in the LDAP state: %+v", user)
			}
		case "alice":
			if user.KeptPassword || user.PasswordUnwritten {
				t.Fatalf("person in the LDAP state: %+v", user)
			}
		}
	}
	if again := syncPassword(t, f.app, "su_bot"); again != second {
		t.Fatal("the restored account got another password")
	}

	// The history says who did what, and never contains a password.
	kinds := map[string]int{}
	for _, event := range f.recorder.Snapshot() {
		generic, ok := event.(change.GenericEvent)
		if !ok || !strings.HasPrefix(generic.EventKind, "service_password.") {
			continue
		}
		kinds[generic.EventKind]++
		for key, value := range generic.Data {
			if key != "user_id" || value != bot.ID || strings.Contains(value, first) || strings.Contains(value, second) {
				t.Fatalf("event %s has data %v", generic.EventKind, generic.Data)
			}
		}
	}
	if kinds["service_password.changed"] != 2 || kinds["service_password.shown"] != 4 || kinds["service_password.written"] != 3 {
		t.Fatalf("service password events = %v", kinds)
	}
	var stored []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT ciphertext FROM service_passwords WHERE user_id=$1`, bot.ID).Scan(&stored); err != nil ||
		bytes.Contains(stored, []byte(second)) {
		t.Fatalf("stored ciphertext contains the password (%v)", err)
	}
}

func TestServicePasswordKeyProblemsFailSafely(t *testing.T) {
	f := setup(t)
	ctx := context.Background()

	// Without a key a new service account starts with no kept password,
	// like an imported one, and nothing can be made.
	f.user("alice")
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "su_early", DisplayName: "Early", Kind: "service"}); err != nil {
		t.Fatal(err)
	}
	if state := passwordState(t, f.app, "su_early"); state != application.ServicePasswordNone {
		t.Fatalf("without a key: %s", state)
	}
	if _, err := f.app.ShowServicePassword(ctx, "su_early"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("show without a kept password: %v", err)
	}
	if _, err := f.app.ChangeServicePassword(ctx, "su_early"); !application.IsKind(err, application.KindUnavailable) {
		t.Fatalf("change without a key: %v", err)
	}

	// With the key, an existing account gets a password by changing it.
	key := newPasswordKey(t)
	f.app.ConfigureServicePasswords(key)
	if status, err := f.app.ChangeServicePassword(ctx, "su_early"); err != nil || status.State != application.ServicePasswordWaiting {
		t.Fatalf("make a password: %+v %v", status, err)
	}
	early := syncPassword(t, f.app, "su_early")
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "su_other", DisplayName: "Other", Kind: "service"}); err != nil {
		t.Fatal(err)
	}
	syncPassword(t, f.app, "su_other")

	// Another key can't read it, and says which key it needs.
	f.app.ConfigureServicePasswords(newPasswordKey(t))
	_, err := f.app.ShowServicePassword(ctx, "su_early")
	if !application.IsKind(err, application.KindUnavailable) || !strings.Contains(err.Error(), key.ID()) {
		t.Fatalf("show with another key: %v", err)
	}
	if _, err := f.app.ServicePasswordToWrite(ctx, "su_early"); !application.IsKind(err, application.KindUnavailable) {
		t.Fatalf("write with another key: %v", err)
	}
	f.app.ConfigureServicePasswords(key)

	// A ciphertext copied to another account doesn't decrypt there.
	if _, err := f.pool.Exec(ctx, `DELETE FROM service_passwords WHERE user_id=(SELECT id FROM users WHERE username='su_other');
		INSERT INTO service_passwords(user_id,state,key_id,nonce,ciphertext,written_at)
		SELECT (SELECT id FROM users WHERE username='su_other'),'current',key_id,nonce,ciphertext,written_at
		FROM service_passwords WHERE user_id=(SELECT id FROM users WHERE username='su_early')`); err != nil {
		t.Fatal(err)
	}
	shown, err := f.app.ShowServicePassword(ctx, "su_other")
	if !application.IsKind(err, application.KindUnavailable) || shown.Password != "" || strings.Contains(err.Error(), early) {
		t.Fatalf("show a copied ciphertext: %q %v", shown.Password, err)
	}
}

func TestDatabaseProtectsKeptPasswords(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.app.ConfigureServicePasswords(newPasswordKey(t))
	alice := f.user("alice")
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "su_bot", DisplayName: "Bot", Kind: "service"}); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO service_passwords(user_id,state,key_id,nonce,ciphertext) VALUES($1,$2,'0123456789abcdef',$3,$4)`
	nonce, ciphertext := bytes.Repeat([]byte{1}, 12), bytes.Repeat([]byte{2}, 40)
	for name, statement := range map[string]func() error{
		"a person's password": func() error { _, err := f.pool.Exec(ctx, insert, alice, "pending", nonce, ciphertext); return err },
		"a second pending password": func() error {
			_, err := f.pool.Exec(ctx, insert, userID(t, f, "su_bot"), "pending", nonce, ciphertext)
			return err
		},
		"a changed ciphertext": func() error {
			_, err := f.pool.Exec(ctx, `UPDATE service_passwords SET ciphertext=$1`, ciphertext)
			return err
		},
		"a written pending password": func() error {
			_, err := f.pool.Exec(ctx, `UPDATE service_passwords SET written_at=now()`)
			return err
		},
	} {
		if err := statement(); err == nil {
			t.Errorf("the database accepted %s", name)
		}
	}
	syncPassword(t, f.app, "su_bot")
	if _, err := f.pool.Exec(ctx, `UPDATE service_passwords SET state='pending',written_at=NULL`); err == nil {
		t.Error("a current password became pending again")
	}
}

func TestServicePasswordsThroughTheAPIAndUI(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	app.ConfigureServicePasswords(newPasswordKey(t))
	adminToken := bootstrapToken(t, app)
	api := httpapi.New(app)
	admin := map[string]string{"Authorization": "Bearer " + adminToken}
	created := apiCall(t, api, http.MethodPost, "/api/v1/users", map[string]any{
		"type": "user", "username": "su_elasticsearch_reader", "display_name": "Elasticsearch reader", "kind": "service",
	}, mergeHeaders(admin, map[string]string{"Idempotency-Key": "create-reader"}))
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "password") {
		t.Fatalf("create: status=%d body=%s", created.Code, created.Body.String())
	}
	status := apiCall(t, api, http.MethodGet, "/api/v1/users/su_elasticsearch_reader/service-password", nil, admin)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"state":"waiting"`) {
		t.Fatalf("status: %d %s", status.Code, status.Body.String())
	}
	early := apiCall(t, api, http.MethodPost, "/api/v1/users/su_elasticsearch_reader/service-password/reveal", nil, admin)
	if early.Code != http.StatusConflict {
		t.Fatalf("reveal before the sync: %d %s", early.Code, early.Body.String())
	}
	password := syncPassword(t, app, "su_elasticsearch_reader")

	revealed := apiCall(t, api, http.MethodPost, "/api/v1/users/su_elasticsearch_reader/service-password/reveal", nil, admin)
	var body struct {
		Type, Username, Password string
	}
	if revealed.Code != http.StatusOK || json.Unmarshal(revealed.Body.Bytes(), &body) != nil || body.Password != password ||
		body.Type != "service_password_reveal" || revealed.Header().Get("Cache-Control") != "no-store" || revealed.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("reveal: status=%d headers=%v body=%s", revealed.Code, revealed.Header(), revealed.Body.String())
	}
	if withBody := apiCall(t, api, http.MethodPost, "/api/v1/users/su_elasticsearch_reader/service-password/reveal", map[string]any{"x": 1}, admin); withBody.Code != http.StatusBadRequest {
		t.Fatalf("reveal with a body: %d", withBody.Code)
	}
	if person := apiCall(t, api, http.MethodGet, "/api/v1/users/administrator/service-password", nil, admin); person.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status of the administrator: %d", person.Code)
	}
	changed := apiCall(t, api, http.MethodPost, "/api/v1/users/su_elasticsearch_reader/service-password/changes", nil, admin)
	if changed.Code != http.StatusAccepted || !strings.Contains(changed.Body.String(), `"state":"changing"`) ||
		strings.Contains(changed.Body.String(), "password\":") || changed.Header().Get("Location") != "/api/v1/users/su_elasticsearch_reader/service-password" {
		t.Fatalf("change: status=%d body=%s", changed.Code, changed.Body.String())
	}
	user := apiCall(t, api, http.MethodGet, "/api/v1/users/su_elasticsearch_reader", nil, admin)
	if strings.Contains(user.Body.String(), password) {
		t.Fatal("the user resource contains the password")
	}
	history := apiCall(t, api, http.MethodGet, "/api/v1/users/su_elasticsearch_reader/history", nil, admin)
	for _, want := range []string{"Showed the password of su_elasticsearch_reader.", "LDAP got the password of su_elasticsearch_reader.",
		"Made a new password for su_elasticsearch_reader; LDAP gets it at the next sync."} {
		if !strings.Contains(history.Body.String(), want) {
			t.Fatalf("history lacks %q: %s", want, history.Body.String())
		}
	}
	var leaked bool
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE payload::text LIKE '%' || $1 || '%')
		OR EXISTS(SELECT 1 FROM api_idempotency_keys WHERE response_snapshot::text LIKE '%' || $1 || '%')`, password).Scan(&leaked); err != nil || leaked {
		t.Fatalf("the password is stored outside service_passwords (%v)", err)
	}

	// The UI: the account page offers the actions, showing answers a POST.
	adminPassword := "correctly-long-local-admin-secret"
	if err := app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	session, err := app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	ui, err := httpui.New(app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	botID := userID(t, f, "su_elasticsearch_reader")
	page := uiCall(t, ui, http.MethodGet, "/users/"+botID+"/password", nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "The old one works until the next sync") {
		t.Fatalf("account page while changing: %d %s", page.Code, page.Body.String())
	}
	second := syncPassword(t, app, "su_elasticsearch_reader")
	page = uiCall(t, ui, http.MethodGet, "/users/"+botID+"/password", nil, cookie)
	if !strings.Contains(page.Body.String(), "Show password") || !strings.Contains(page.Body.String(), "Change password") ||
		strings.Contains(page.Body.String(), second) {
		t.Fatalf("account page: %s", page.Body.String())
	}
	csrf := formValue(t, page.Body.String(), "csrf_token")
	if get := uiCall(t, ui, http.MethodGet, "/users/"+botID+"/password/show", nil, cookie); get.Code == http.StatusOK {
		t.Fatal("the password page answers a GET")
	}
	shown := uiCall(t, ui, http.MethodPost, "/users/"+botID+"/password/show", url.Values{"csrf_token": {csrf}}, cookie)
	if shown.Code != http.StatusOK || !strings.Contains(shown.Body.String(), second) || shown.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("show page: %d %v %s", shown.Code, shown.Header(), shown.Body.String())
	}
	if forged := uiCall(t, ui, http.MethodPost, "/users/"+botID+"/password/show", url.Values{"csrf_token": {"forged"}}, cookie); forged.Code != http.StatusForbidden ||
		strings.Contains(forged.Body.String(), second) {
		t.Fatalf("show without the CSRF token: %d", forged.Code)
	}
	confirm := uiCall(t, ui, http.MethodGet, "/users/"+botID+"/password/change", nil, cookie)
	if confirm.Code != http.StatusOK || !strings.Contains(confirm.Body.String(), "every service that signs in as") {
		t.Fatalf("change confirmation: %d %s", confirm.Code, confirm.Body.String())
	}
	changedUI := uiCall(t, ui, http.MethodPost, "/users/"+botID+"/password/change", url.Values{"csrf_token": {csrf}}, cookie)
	if changedUI.Code != http.StatusSeeOther || passwordState(t, app, "su_elasticsearch_reader") != application.ServicePasswordChanging {
		t.Fatalf("change in the UI: %d", changedUI.Code)
	}
}

// A service account's Password tab says who last made its password and who
// last saw it, to those who may read its history.
func TestServicePasswordHistorySaysWhoChangedAndSawIt(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	f.app.ConfigureServicePasswords(newPasswordKey(t))
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	ownerID, plainID := f.user("bot_owner"), f.user("plain")
	_, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "bots", DisplayName: "Bots", Owners: []string{"bot_owner"}})
	mustAllow(t, "create domain", err)
	owner := as(ownerID)
	bot, err := f.app.CreateUser(owner, application.CreateUser{Username: "su_helper", Domain: "bots", DisplayName: "Helper", Kind: "service"})
	mustAllow(t, "the owner creates a service account", err)
	acts, err := f.app.ServicePasswordHistory(admin, bot.ID)
	if err != nil || acts.ChangedAt == nil || acts.ChangedBy != "bot_owner" || acts.ShownAt != nil || acts.ShownTo != "" {
		t.Fatalf("a new account: %+v %v", acts, err)
	}
	syncPassword(t, f.app, "su_helper")
	_, err = f.app.ShowServicePassword(admin, "su_helper")
	mustAllow(t, "show", err)
	_, err = f.app.ShowServicePassword(owner, "su_helper")
	mustAllow(t, "show again", err)
	_, err = f.app.ChangeServicePassword(admin, "su_helper")
	mustAllow(t, "change", err)
	acts, err = f.app.ServicePasswordHistory(owner, bot.ID)
	if err != nil || acts.ChangedBy != application.BreakGlassUsername || acts.ShownAt == nil || acts.ShownTo != "bot_owner" {
		t.Fatalf("after showing and changing: %+v %v", acts, err)
	}
	_, err = f.app.ServicePasswordHistory(as(plainID), bot.ID)
	mustForbid(t, "someone else reads who saw it", err)
}
