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
	"grant/internal/httpui"
)

// A sensitive action in Management needs a sign-in or a confirmation from the
// last ten minutes. Confirming takes the password the person signed in with;
// a wrong one confirms nothing and counts as one at sign-in. API tokens
// aren't asked.
func TestSensitiveActionsNeedARecentConfirmation(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	admin := as(bootstrapApprover(t, f))
	rootID := f.user("root_owner")
	_, err := f.app.AddDomainOwner(admin, "", "root_owner")
	mustAllow(t, "make a root owner", err)
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"root_owner": "root-owner-fixture-password"}, nil); err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false, SignInMethod: application.SignInLDAP})
	if err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "root_owner", Password: "root-owner-fixture-password"})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	tokens := "/users/" + rootID + "/tokens/new"
	hour := time.Hour
	if got := uiCall(t, handler, http.MethodGet, tokens, nil, cookie); got.Code != http.StatusOK {
		t.Fatalf("just signed in, the token form: %d", got.Code)
	}

	age := func() {
		t.Helper()
		if _, err := f.pool.Exec(ctx, `UPDATE web_sessions SET confirmed_at=confirmed_at-interval '11 minutes' WHERE user_id=$1`, rootID); err != nil {
			t.Fatal(err)
		}
	}
	age()
	confirm := "/confirm?next=" + url.QueryEscape(tokens)
	if got := uiCall(t, handler, http.MethodGet, tokens, nil, cookie); got.Code != http.StatusSeeOther || got.Header().Get("Location") != confirm {
		t.Fatalf("eleven minutes on, the token form: %d %q", got.Code, got.Header().Get("Location"))
	}
	var sessionID string
	if err := f.pool.QueryRow(ctx, `SELECT id::text FROM web_sessions WHERE user_id=$1`, rootID).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	fromSession := change.WithCredential(as(rootID), "web_session", sessionID)
	_, err = f.app.CreateAPIToken(fromSession, application.CreateAPIToken{UserID: rootID, Name: "laptop", Lifetime: &hour})
	if !application.IsKind(err, application.KindUnconfirmed) {
		t.Fatalf("a token from an unconfirmed session: %v", err)
	}
	f.user("chat_owner")
	_, err = f.app.CreateDomain(fromSession, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	if !application.IsKind(err, application.KindUnconfirmed) {
		t.Fatalf("an owner given from an unconfirmed session: %v", err)
	}
	_, err = f.app.CreateDomain(change.WithCredential(as(rootID), "api_token", ""), application.CreateDomain{Name: "chat", DisplayName: "Chat",
		Owners: []string{"chat_owner"}})
	mustAllow(t, "an owner given with an API token", err)

	failures := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='ldap_login.failed'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	page := uiCall(t, handler, http.MethodGet, confirm, nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Your password") {
		t.Fatalf("the confirm page: %d %s", page.Code, page.Body.String())
	}
	csrf := formValue(t, page.Body.String(), "csrf_token")
	before := failures()
	wrong := uiCall(t, handler, http.MethodPost, "/confirm", url.Values{"csrf_token": {csrf}, "next": {tokens}, "password": {"not-it"}}, cookie)
	if wrong.Code != http.StatusUnauthorized || !strings.Contains(wrong.Body.String(), "Wrong password.") || failures() != before+1 {
		t.Fatalf("a wrong password: %d, %d failures counted", wrong.Code, failures()-before)
	}
	right := uiCall(t, handler, http.MethodPost, "/confirm", url.Values{"csrf_token": {csrf}, "next": {tokens}, "password": {"root-owner-fixture-password"}}, cookie)
	if right.Code != http.StatusSeeOther || right.Header().Get("Location") != tokens {
		t.Fatalf("the right password: %d %q", right.Code, right.Header().Get("Location"))
	}
	if got := uiCall(t, handler, http.MethodGet, tokens, nil, cookie); got.Code != http.StatusOK {
		t.Fatalf("confirmed, the token form: %d", got.Code)
	}
	_, err = f.app.CreateAPIToken(fromSession, application.CreateAPIToken{UserID: rootID, Name: "laptop", Lifetime: &hour})
	mustAllow(t, "a token from a confirmed session", err)
	var confirmations int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='web_session.confirmed'`).Scan(&confirmations); err != nil || confirmations != 1 {
		t.Errorf("confirmations in history: %d %v", confirmations, err)
	}
}

// Single sign-on confirms by signing in again at the provider, as the same
// person. A sign-in the provider didn't prove fresh doesn't count as one.
func TestSingleSignOnConfirmsWithAFreshSignIn(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	aliceID := f.user("oidc_alice")
	provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
		"alice":   {Issuer: "https://identity.example.test", Subject: "subject-1", Username: "oidc_alice"},
		"someone": {Issuer: "https://identity.example.test", Subject: "subject-2", Username: "oidc_bob"},
	}}
	f.user("oidc_bob")
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil || provider.fresh {
		t.Fatalf("a sign-in asked for a fresh one: %v", err)
	}
	session, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var sessionID string
	var confirmed bool
	read := func() {
		t.Helper()
		if err := f.pool.QueryRow(ctx, `SELECT id::text,confirmed_at IS NOT NULL FROM web_sessions WHERE token_hash=$1`,
			sha256Bytes(session.Token)).Scan(&sessionID, &confirmed); err != nil {
			t.Fatal(err)
		}
	}
	if read(); confirmed {
		t.Fatal("a sign-in the provider may have reused confirmed the session")
	}
	fromSession := change.WithCredential(as(aliceID), "web_session", sessionID)
	if _, err := f.app.BeginOIDCConfirm(fromSession, "/users"); err != nil || !provider.fresh {
		t.Fatalf("confirming didn't ask for a fresh sign-in: %v", err)
	}
	if _, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "someone"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("someone else signing in confirmed alice: %v", err)
	}
	if read(); confirmed {
		t.Fatal("someone else signing in confirmed alice")
	}
	if _, err := f.app.BeginOIDCConfirm(fromSession, "/users"); err != nil {
		t.Fatal(err)
	}
	done, next, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "alice")
	if err != nil || !done.Confirmation || done.Token != "" || next != "/users" {
		t.Fatalf("alice confirming: %+v %q %v", done, next, err)
	}
	if read(); !confirmed {
		t.Fatal("alice's fresh sign-in didn't confirm her session")
	}
}
