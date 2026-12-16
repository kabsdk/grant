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

// Single sign-on confirms from when the person last signed in at the provider,
// which may be before this sign-in: one from the last ten minutes confirms the
// session, and an older one, or one of unknown age, has to be renewed there by
// the same person.
func TestSingleSignOnConfirmsFromTheProviderSignIn(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	aliceID := f.user("oidc_alice")
	f.user("oidc_bob")
	ago := func(subject, username string, age time.Duration) application.OIDCIdentity {
		return application.OIDCIdentity{Issuer: "https://identity.example.test", Subject: subject, Username: username, SignedInAt: time.Now().Add(-age)}
	}
	unknown := ago("subject-1", "oidc_alice", 0)
	unknown.SignedInAt = time.Time{}
	provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
		"now":          ago("subject-1", "oidc_alice", 0),
		"nine minutes": ago("subject-1", "oidc_alice", 9*time.Minute),
		"an hour":      ago("subject-1", "oidc_alice", time.Hour),
		"unknown":      unknown,
		"ahead":        ago("subject-1", "oidc_alice", -time.Hour),
		"someone else": ago("subject-2", "oidc_bob", 0),
	}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}
	signIn := func(code string) (token string) {
		t.Helper()
		if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil || provider.maxAge != 0 {
			t.Fatalf("a sign-in asked for one from the last %s: %v", provider.maxAge, err)
		}
		session, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, code)
		if err != nil {
			t.Fatal(err)
		}
		return session.Token
	}
	// left is how much longer the session is confirmed.
	left := func(token string) time.Duration {
		t.Helper()
		principal, err := f.app.AuthenticateWebSession(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		if principal.ConfirmedUntil.IsZero() {
			return 0
		}
		return time.Until(principal.ConfirmedUntil)
	}
	for code, want := range map[string]time.Duration{"now": 10 * time.Minute, "nine minutes": time.Minute, "an hour": 0, "unknown": 0, "ahead": 10 * time.Minute} {
		if got := left(signIn(code)); got > want+time.Second || got < want-30*time.Second {
			t.Errorf("signed in at the provider: %s: confirmed for %s more, want %s", code, got, want)
		}
	}

	token := signIn("an hour")
	var sessionID string
	if err := f.pool.QueryRow(ctx, `SELECT id::text FROM web_sessions WHERE token_hash=$1`, sha256Bytes(token)).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	fromSession := change.WithCredential(as(aliceID), "web_session", sessionID)
	confirm := func(code string) (application.WebSession, string, error) {
		t.Helper()
		if _, err := f.app.BeginOIDCConfirm(fromSession, "/users"); err != nil || provider.maxAge != application.ConfirmedFor {
			t.Fatalf("confirming asked for a sign-in from the last %s: %v", provider.maxAge, err)
		}
		return f.app.CompleteOIDCSignIn(ctx, provider.state, code)
	}
	for _, code := range []string{"someone else", "unknown"} {
		if _, _, err := confirm(code); !application.IsKind(err, application.KindUnauthorized) || left(token) != 0 {
			t.Fatalf("signed in at the provider: %s: confirmed alice: %v", code, err)
		}
	}
	for code, want := range map[string]time.Duration{"nine minutes": time.Minute, "now": 10 * time.Minute} {
		done, next, err := confirm(code)
		if err != nil || !done.Confirmation || done.Token != "" || next != "/users" {
			t.Fatalf("alice confirming: %+v %q %v", done, next, err)
		}
		if got := left(token); got > want+time.Second || got < want-30*time.Second {
			t.Errorf("confirmed by a sign-in: %s: for %s more, want %s", code, got, want)
		}
	}
}
