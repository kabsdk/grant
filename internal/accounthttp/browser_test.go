package accounthttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
	"grant/web"
)

type loginBackend struct {
	Commands
	logins int
}

func (*loginBackend) Ready(context.Context) error { return nil }
func (*loginBackend) Context(context.Context, p.Secret, []p.Family) (*p.Context, error) {
	return &p.Context{Family: "preauthentication", CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (*loginBackend) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	return &p.PreauthIssued{Family: "preauthentication", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}

func (b *loginBackend) LoginLDAP(context.Context, p.Secret, p.LDAPSignIn) (*p.AccountCredential, error) {
	b.logins++
	return nil, &accounts.Error{Code: "authentication_failed"}
}

func TestSelfServiceLoginUsesSharedUIAndExplainsRecovery(t *testing.T) {
	c := config(t)
	b := &loginBackend{}
	h := New(c, b)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/login"))
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, `class="panel stack"`) || !strings.Contains(body, `href="/static/account.css"`) || !strings.Contains(body, `class="brand"`) || !strings.Contains(body, "signs in to management, not here") || strings.Contains(body, "/login/break-glass") {
		t.Fatal("shared login layout or recovery guidance missing")
	}
	if strings.Contains(body, `name="next"`) || strings.Contains(body, `href="/users"`) {
		t.Fatal("management form fields or navigation leaked into public login")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/static/account.css"))
	css, _ := web.Assets.ReadFile("static/account.css")
	if w.Code != 200 || w.Body.String() != string(css) || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Fatal("Grant stylesheet unavailable to the public page")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, passwordSignIn(c.Origin))
	if w.Code != 401 || b.logins != 1 || !strings.Contains(w.Body.String(), "recovery account signs in to management, not here") || strings.Contains(w.Body.String(), "synthetic wrong password") {
		t.Fatal("recovery rejection did not explain the correct interface")
	}
}

// passwordSignIn is a complete password form posted from a sign-in page.
func passwordSignIn(origin string) *http.Request {
	values := url.Values{"username": {"administrator"}, "password": {"synthetic wrong password"}, "csrf_token": {strings.Repeat("A", 43)}}
	r := request("/login")
	r.Method = "POST"
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Body = io.NopCloser(strings.NewReader(values.Encode()))
	r.AddCookie(&http.Cookie{Name: cookieNames[p.PreauthenticationFamily], Value: strings.Repeat("A", 43)})
	return r
}

// With single sign-on the password form is hidden, and posting it anyway
// must not reach the directory: that would skip the provider.
func TestPasswordSignInIsNotFoundWithSingleSignOn(t *testing.T) {
	c := config(t)
	c.SignInMethod, c.ProviderName = "oidc", "Test SSO"
	b := &loginBackend{}
	h := New(c, b)
	posted, unknown := httptest.NewRecorder(), httptest.NewRecorder()
	h.ServeHTTP(posted, passwordSignIn(c.Origin))
	r := passwordSignIn(c.Origin)
	r.URL.Path = "/login/password"
	h.ServeHTTP(unknown, r)
	if posted.Code != 404 || b.logins != 0 || posted.Body.String() != unknown.Body.String() || len(posted.Result().Cookies()) != 0 {
		t.Fatal("password sign-in answered with single sign-on", posted.Code, b.logins, posted.Body.String())
	}
	// The sign-in page itself still offers single sign-on.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/login"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/login/oidc"`) {
		t.Fatal("sign-in page unavailable with single sign-on", w.Code)
	}
}

func TestTypedUsernamesAreLowercased(t *testing.T) {
	if got := typedUsername("  Alice "); got != "alice" {
		t.Fatalf("typed username became %q", got)
	}
}
