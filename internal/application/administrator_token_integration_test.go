package application_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpapi"
	"grant/internal/httpui"
)

func TestAdministratorTokenIsMadeAndRevokedOnPurpose(t *testing.T) {
	f := setup(t)
	cli := change.WithSource(context.Background(), "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	adminID := userID(t, f, application.BreakGlassUsername)
	if status, err := f.app.AdministratorToken(cli); err != nil || status != nil {
		t.Fatalf("bootstrap made a token: %+v %v", status, err)
	}

	issued, err := f.app.CreateAdministratorToken(cli)
	if err != nil {
		t.Fatal(err)
	}
	if issued.ExpiresAt == nil || issued.ExpiresAt.After(time.Now().Add(application.AdministratorTokenLifetime+time.Minute)) {
		t.Fatalf("token expires %v, more than a day away", issued.ExpiresAt)
	}
	// A second token is refused while the first is valid: never a silent
	// replacement.
	if _, err := f.app.CreateAdministratorToken(cli); !application.IsKind(err, application.KindConflict) || !strings.Contains(err.Error(), "revoke it first") {
		t.Fatalf("second token: %v", err)
	}
	api := httpapi.New(f.app)
	bearer := map[string]string{"Authorization": "Bearer " + issued.Token}
	if response := apiCall(t, api, http.MethodGet, "/api/v1/users", nil, bearer); response.Code != http.StatusOK {
		t.Fatalf("the token doesn't work: %d", response.Code)
	}

	// Every IAM administrator can manage every user's tokens, including the
	// recovery administrator's. Creating still fails while one is active.
	alice := f.user("alice")
	if _, err := f.app.AddDomainOwner(cli, "", "alice"); err != nil {
		t.Fatal(err)
	}
	if status, err := f.app.AdministratorToken(as(alice)); err != nil || status == nil {
		t.Fatalf("another IAM administrator cannot view the token: %+v %v", status, err)
	}
	if _, err := f.app.CreateAdministratorToken(as(alice)); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("a second administrator token did not fail: %v", err)
	}

	// Another IAM administrator revokes it. Revocation ends it at once; then a
	// new one may be made deliberately.
	if revoked, err := f.app.RevokeAdministratorToken(as(alice)); err != nil || !revoked {
		t.Fatalf("revoke: %v %v", revoked, err)
	}
	if response := apiCall(t, api, http.MethodGet, "/api/v1/users", nil, bearer); response.Code != http.StatusUnauthorized {
		t.Fatalf("a revoked token still works: %d", response.Code)
	}
	if revoked, err := f.app.RevokeAdministratorToken(cli); err != nil || revoked {
		t.Fatalf("revoke without a token: %v %v", revoked, err)
	}
	if _, err := f.app.CreateAdministratorToken(as(alice)); err != nil {
		t.Fatalf("a new token after revoking: %v", err)
	}

	// An expired token doesn't block a new one.
	tx, err := f.pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	for _, statement := range []string{`ALTER TABLE api_tokens DISABLE TRIGGER api_tokens_check`,
		`UPDATE api_tokens SET expires_at=created_at-interval '1 second' WHERE user_id='` + adminID + `' AND revoked_at IS NULL`,
		`ALTER TABLE api_tokens ENABLE TRIGGER api_tokens_check`} {
		if _, err := tx.Exec(context.Background(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateAdministratorToken(cli); err != nil {
		t.Fatalf("a new token after the old one expired: %v", err)
	}
}

func TestDatabaseKeepsTheAdministratorToTheTokenRules(t *testing.T) {
	f := setup(t)
	cli := change.WithSource(context.Background(), "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	adminID := userID(t, f, application.BreakGlassUsername)
	if _, err := f.app.CreateAdministratorToken(cli); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO api_tokens(user_id,name,token_hash,token_hint,expires_at) VALUES($1,$2,$3,'hint',transaction_timestamp()+$4::interval)`
	for name, statement := range map[string]func() error{
		"a second valid token": func() error {
			_, err := f.pool.Exec(context.Background(), insert, adminID, "second", sha256Bytes("second"), "1 hour")
			return err
		},
		"an extended token": func() error {
			_, err := f.pool.Exec(context.Background(), `UPDATE api_tokens SET expires_at=expires_at+interval '1 day' WHERE user_id=$1`, adminID)
			return err
		},
	} {
		if err := statement(); err == nil {
			t.Errorf("the database accepted %s", name)
		}
	}
	if _, err := f.app.RevokeAdministratorToken(cli); err != nil {
		t.Fatal(err)
	}
	for name, statement := range map[string]func() error{
		"a token valid for two days": func() error {
			_, err := f.pool.Exec(context.Background(), insert, adminID, "long", sha256Bytes("long"), "2 days")
			return err
		},
		"a token that never expires": func() error {
			_, err := f.pool.Exec(context.Background(), `INSERT INTO api_tokens(user_id,name,token_hash,token_hint) VALUES($1,'forever',$2,'hint')`, adminID, sha256Bytes("forever"))
			return err
		},
		"an unrevoked token": func() error {
			_, err := f.pool.Exec(context.Background(), `UPDATE api_tokens SET revoked_at=NULL WHERE user_id=$1`, adminID)
			return err
		},
	} {
		if err := statement(); err == nil {
			t.Errorf("the database accepted %s", name)
		}
	}
}

func TestDatabaseSerializesTokenCreationWithAdministratorPromotion(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cli := change.WithSource(ctx, "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	aliceID := f.user("alice")

	// Hold a direct token insert open after its trigger has locked Alice. A
	// concurrent promotion must wait, then see the committed ordinary token
	// and fail instead of giving that unbounded token administrator authority.
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO api_tokens(user_id,name,token_hash,token_hint)
		VALUES($1,'ordinary',$2,'hint')`, aliceID, sha256Bytes("ordinary")); err != nil {
		t.Fatal(err)
	}
	promoted := make(chan error, 1)
	go func() {
		_, err := f.app.AddDomainOwner(cli, "", "alice")
		promoted <- err
	}()
	select {
	case err := <-promoted:
		t.Fatalf("promotion did not wait for token creation: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-promoted; err == nil || !strings.Contains(err.Error(), "revoke the user's active API tokens") {
		t.Fatalf("promotion with the concurrently created token: %v", err)
	}
}

func TestTokenRulesForPeopleServicesAndIAMAdministrators(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cli := change.WithSource(ctx, "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	adminID := userID(t, f, application.BreakGlassUsername)

	// A person manages any number of their own tokens, including tokens with
	// no expiry or a long lifetime.
	aliceID := f.user("alice")
	self := as(aliceID)
	first, err := f.app.CreateAPIToken(self, application.CreateAPIToken{UserID: aliceID, Name: "laptop", Comment: "Alice's laptop"})
	if err != nil || first.ExpiresAt != nil {
		t.Fatalf("non-expiring person token: %+v %v", first, err)
	}
	long := 100 * 365 * 24 * time.Hour
	second, err := f.app.CreateAPIToken(self, application.CreateAPIToken{UserID: aliceID, Name: "automation", Lifetime: &long})
	if err != nil {
		t.Fatalf("long-lived person token: %v", err)
	}
	if err := f.app.UpdateAPITokenComment(self, aliceID, second.ID, "home automation"); err != nil {
		t.Fatal(err)
	}
	inventory, err := f.app.ListAPITokens(self, aliceID)
	if err != nil || len(inventory.Tokens) != 2 || inventory.Administrator {
		t.Fatalf("person inventory: %+v %v", inventory, err)
	}

	// Promotion never silently changes or revokes those powerful credentials.
	if _, err := f.app.AddDomainOwner(cli, "", "alice"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("promotion with active tokens: %v", err)
	}
	if _, err := f.app.RevokeAPIToken(self, aliceID, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.RevokeAPIToken(self, aliceID, second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddDomainOwner(cli, "", "alice"); err != nil {
		t.Fatalf("promotion after explicit revocation: %v", err)
	}
	tooLong := application.AdministratorTokenLifetime + time.Minute
	if _, err := f.app.CreateAPIToken(self, application.CreateAPIToken{UserID: aliceID, Name: "too-long", Lifetime: &tooLong}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("long IAM-administrator token: %v", err)
	}
	day := application.AdministratorTokenLifetime
	adminToken, err := f.app.CreateAPIToken(self, application.CreateAPIToken{UserID: aliceID, Name: "admin", Lifetime: &day})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateAPIToken(self, application.CreateAPIToken{UserID: aliceID, Name: "second-admin", Lifetime: &day}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("second IAM-administrator token: %v", err)
	}

	// A domain owner creates the service identity and manages its tokens. The
	// service cannot use a browser to manage itself, and it cannot become an
	// IAM administrator.
	ownerID := f.user("matrix_owner")
	if _, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}}); err != nil {
		t.Fatal(err)
	}
	service, err := f.app.CreateUser(as(ownerID), application.CreateUser{Username: "matrix_bot", DisplayName: "Matrix bot", Kind: application.UserKindService, Domain: "matrix"})
	if err != nil {
		t.Fatal(err)
	}
	serviceToken, err := f.app.CreateAPIToken(as(ownerID), application.CreateAPIToken{UserID: service.ID, Name: "production", Comment: "matrix namespace"})
	if err != nil || serviceToken.ExpiresAt != nil {
		t.Fatalf("service token: %+v %v", serviceToken, err)
	}
	if _, err := f.app.ListAPITokens(as(service.ID), service.ID); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("service account manages itself: %v", err)
	}
	if _, err := f.app.AddDomainOwner(as(adminID), "", service.Username); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("service account became IAM administrator: %v", err)
	}

	// Any IAM administrator can revoke any of these credentials. Retirement
	// also revokes every remaining credential permanently.
	if _, err := f.app.RevokeAPIToken(as(adminID), aliceID, adminToken.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.PatchUser(as(ownerID), application.UserPatch{ID: service.ID, Status: ptr("retired"), ExpectedRevision: service.Revision}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AuthenticateAPIToken(ctx, serviceToken.Token); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("retired service token still works: %v", err)
	}
}

func TestAdministratorTokenInTheUI(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cli := change.WithSource(ctx, "cli")
	if _, err := f.app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	adminID := userID(t, f, application.BreakGlassUsername)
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
	page := uiCall(t, ui, http.MethodGet, "/users/"+adminID, nil, cookie).Body.String()
	if !strings.Contains(page, "No API tokens") || !strings.Contains(page, "/tokens/new\">") || !strings.Contains(page, "Create token</a>") || strings.Contains(page, ">Revoke</button>") {
		t.Fatalf("page without a token: %s", page)
	}
	form := uiCall(t, ui, http.MethodGet, "/users/"+adminID+"/tokens/new", nil, cookie)
	csrf := formValue(t, form.Body.String(), "csrf_token")
	values := url.Values{"csrf_token": {csrf}, "name": {"break-glass"}, "comment": {"recovery test"},
		"lifetime_value": {"24"}, "lifetime_unit": {"hours"}}
	created := uiCall(t, ui, http.MethodPost, "/users/"+adminID+"/tokens/new", values, cookie)
	body := created.Body.String()
	if created.Code != http.StatusOK || !strings.Contains(body, `class="copy-field"`) || !strings.Contains(body, "grant_") ||
		created.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create in the UI: %d %s", created.Code, body)
	}
	page = uiCall(t, ui, http.MethodGet, "/users/"+adminID, nil, cookie).Body.String()
	if !strings.Contains(page, `disabled title="Revoke the current token first">`) || !strings.Contains(page, ">Revoke</button>") {
		t.Fatalf("page with a token: %s", page)
	}
	if again := uiCall(t, ui, http.MethodPost, "/users/"+adminID+"/tokens/new", values, cookie); again.Code != http.StatusConflict ||
		!strings.Contains(again.Body.String(), "revoke it first") {
		t.Fatalf("a second token in the UI: %d", again.Code)
	}
	inventory, err := f.app.ListAPITokens(as(adminID), adminID)
	if err != nil || len(inventory.Tokens) != 1 {
		t.Fatalf("token inventory: %+v %v", inventory, err)
	}
	if revoked := uiCall(t, ui, http.MethodPost, "/users/"+adminID+"/tokens/"+inventory.Tokens[0].ID+"/revoke", url.Values{"csrf_token": {csrf}}, cookie); revoked.Code != http.StatusSeeOther {
		t.Fatalf("revoke in the UI: %d", revoked.Code)
	}
	if status, err := f.app.AdministratorToken(cli); err != nil || status != nil {
		t.Fatalf("after revoking: %+v %v", status, err)
	}

	// Another IAM administrator sees the token section and may create the
	// recovery token after the previous one was revoked.
	f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"alice": "alice-ldap-password"}, nil)
	f.user("alice")
	if _, err := f.app.AddDomainOwner(cli, "", "alice"); err != nil {
		t.Fatal(err)
	}
	aliceSession, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "alice-ldap-password"})
	if err != nil {
		t.Fatal(err)
	}
	aliceCookie := &http.Cookie{Name: "grant_session", Value: aliceSession.Token, Path: "/"}
	alicePage := uiCall(t, ui, http.MethodGet, "/users/"+adminID, nil, aliceCookie).Body.String()
	if !strings.Contains(alicePage, "Create token") {
		t.Fatal("another IAM administrator cannot see the token controls")
	}
	aliceForm := uiCall(t, ui, http.MethodGet, "/users/"+adminID+"/tokens/new", nil, aliceCookie)
	aliceValues := url.Values{"csrf_token": {formValue(t, aliceForm.Body.String(), "csrf_token")}, "name": {"commissioning"},
		"lifetime_value": {"1"}, "lifetime_unit": {"hours"}}
	if made := uiCall(t, ui, http.MethodPost, "/users/"+adminID+"/tokens/new", aliceValues, aliceCookie); made.Code != http.StatusOK {
		t.Fatalf("another IAM administrator makes the token: %d %s", made.Code, made.Body.String())
	}
}
