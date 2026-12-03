package accounthttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

var (
	preauthToken = p.Secret(strings.Repeat("P", 42) + "A")
	correlation  = p.Secret(strings.Repeat("C", 42) + "A")
	signedIn     = p.Secret(strings.Repeat("S", 42) + "A")
)

// oidcBackend is a provider round trip that accepts the code "good" from
// the browser holding correlation.
type oidcBackend struct{ Commands }

func (oidcBackend) Context(context.Context, p.Secret, []p.Family) (*p.Context, error) {
	return &p.Context{Family: "preauthentication", CSRFToken: p.Secret(strings.Repeat("F", 43)), ExpiresAt: stamp(time.Hour)}, nil
}

func (oidcBackend) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	return &p.PreauthIssued{Family: "preauthentication", Token: preauthToken, CSRFToken: p.Secret(strings.Repeat("F", 43)), ExpiresAt: stamp(10 * time.Minute)}, nil
}

func (oidcBackend) BeginOIDC(_ context.Context, token p.Secret, _ p.BrowserContext) (*accounts.OIDCStart, error) {
	if token != preauthToken {
		return nil, &accounts.Error{Code: "authentication_required"}
	}
	return &accounts.OIDCStart{URL: "https://sso.example.test/authorize?state=x", Correlation: correlation, ExpiresAt: stamp(10 * time.Minute)}, nil
}

func (oidcBackend) CompleteOIDC(_ context.Context, c p.Secret, state, code string, _ *p.ClientIP) (*p.AccountCredential, error) {
	if c != correlation || state != "x" {
		return nil, &accounts.Error{Code: "authentication_required"}
	}
	if code != "good" {
		return nil, &accounts.Error{Code: "authentication_failed"}
	}
	return &p.AccountCredential{Family: "account", Token: signedIn, ExpiresAt: stamp(30 * time.Minute)}, nil
}

func stamp(d time.Duration) p.Time { return p.Time(time.Now().Add(d).UTC().Format(time.RFC3339Nano)) }

func TestSingleSignOnRoundTrip(t *testing.T) {
	c := config(t)
	c.SignInMethod, c.ProviderName = "oidc", "Test SSO"
	h := New(c, oidcBackend{})
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	cookie := func(w *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range w.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}

	r := request("/login")
	if w := serve(r); w.Code != 200 || !strings.Contains(w.Body.String(), `action="/login/oidc"`) || strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatal("sign-in page does not offer single sign-on", w.Code, w.Body.String())
	}

	r = request("/login/oidc")
	r.Method = "POST"
	r.Header.Set("Origin", c.Origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Body = httptest.NewRequest("POST", "/", strings.NewReader("csrf_token=x")).Body
	r.AddCookie(&http.Cookie{Name: "__Host-grant_account_preauth", Value: string(preauthToken)})
	w := serve(r)
	started := cookie(w, "__Host-grant_account_oidc")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://sso.example.test/authorize?state=x" ||
		started == nil || started.Value != string(correlation) || started.SameSite != http.SameSiteLaxMode || !started.Secure || !started.HttpOnly {
		t.Fatal("start did not send the browser to the provider with a correlation cookie", w.Code, w.Header())
	}

	callback := func(query string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := request("/login/oidc/callback")
		r.URL.RawQuery = query
		for _, c := range cookies {
			r.AddCookie(c)
		}
		return serve(r)
	}
	w = callback("state=x&code=good&iss=https%3A%2F%2Fsso.example.test", started)
	account := cookie(w, "__Host-grant_account")
	if w.Code != 200 || account == nil || account.Value != string(signedIn) || account.SameSite != http.SameSiteStrictMode ||
		!strings.Contains(w.Body.String(), `content="0;url=/account"`) {
		t.Fatal("callback did not sign in", w.Code, w.Body.String())
	}
	if cleared := cookie(w, "__Host-grant_account_oidc"); cleared == nil || cleared.MaxAge >= 0 {
		t.Fatal("correlation cookie kept")
	}
	for name, tc := range map[string]struct {
		query  string
		cookie bool
		status int
	}{
		"no correlation cookie": {"state=x&code=good", false, 400},
		"another browser":       {"state=y&code=good", true, 401},
		"provider refused":      {"state=x&error=access_denied", true, 401},
		"code not accepted":     {"state=x&code=bad", true, 401},
		"no state":              {"code=good", true, 400},
	} {
		var cookies []*http.Cookie
		if tc.cookie {
			cookies = append(cookies, started)
		}
		if w := callback(tc.query, cookies...); w.Code != tc.status || cookie(w, "__Host-grant_account") != nil {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	r = request("/login")
	r.URL.RawQuery = "state=x"
	if w := serve(r); w.Code != 400 {
		t.Fatal("a query reached a page other than the callback", w.Code)
	}

	c.SignInMethod = "ldap"
	h = New(c, oidcBackend{})
	if w := callback("state=x&code=good", started); w.Code != 404 {
		t.Fatal("single sign-on answered while selfservice signs in with LDAP", w.Code)
	}
}
