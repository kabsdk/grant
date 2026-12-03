package application_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/httpui"
)

func accountField(t *testing.T, body, name string) string {
	t.Helper()
	match := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("missing %s in form", name)
	}
	return match[1]
}

func TestManagementLoginKeepsSelfServiceSeparate(t *testing.T) {
	for _, method := range []string{"ldap", "oidc"} {
		t.Run(method, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			bootstrapToken(t, f.app)
			f.user("my_person")
			provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{"first": {Issuer: "https://identity.example.test", Subject: "my-subject", Username: "my_person"}}}
			if err := f.app.ConfigureSignIn(ctx, method, fakeLDAPPasswordVerifier{"my_person": "fixture-password"}, provider); err != nil {
				t.Fatal(err)
			}
			h, err := httpui.New(f.app, httpui.Config{SecureCookies: true, SignInMethod: method})
			if err != nil {
				t.Fatal(err)
			}
			cookies := map[string]*http.Cookie{}
			request := func(method, path string, values url.Values, origin string) *httptest.ResponseRecorder {
				t.Helper()
				var body string
				if values != nil {
					body = values.Encode()
				}
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Host = "grant.example.test"
				for _, c := range cookies {
					r.AddCookie(c)
				}
				if method == "POST" {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					if origin != "" {
						r.Header.Set("Origin", origin)
					}
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				for _, c := range w.Result().Cookies() {
					if c.MaxAge < 0 {
						delete(cookies, c.Name)
					} else {
						cookies[c.Name] = c
					}
				}
				return w
			}
			login := request("GET", "/login", nil, "")
			if method == "ldap" {
				login = request("POST", "/login", url.Values{"username": {"my_person"}, "password": {"fixture-password"}, "next": {"/groups"}, "csrf_token": {accountField(t, login.Body.String(), "csrf_token")}}, "https://grant.example.test")
			} else {
				start := request("GET", "/login/oidc?next=/groups", nil, "")
				if start.Code != 303 {
					t.Fatalf("oidc start %d", start.Code)
				}
				login = request("GET", "/login/oidc/callback?state="+url.QueryEscape(provider.state)+"&code=first", nil, "")
			}
			if login.Code != 303 || login.Header().Get("Location") != "/groups" {
				t.Fatalf("normal sign-in: %d %s", login.Code, login.Body.String())
			}
			groups := request("GET", "/groups", nil, "")
			if groups.Code != 200 || strings.Contains(groups.Body.String(), "/my-account") {
				t.Fatal("management navigation included embedded selfservice")
			}
			for _, path := range []string{"/my-account", "/my-account/profile", "/my-account/oidc/callback", "/account", "/forgot-password", "/reset-password", "/enroll"} {
				for _, verb := range []string{"GET", "POST"} {
					if result := request(verb, path, url.Values{}, "https://grant.example.test"); result.Code != 404 {
						t.Fatalf("selfservice reached management: %s %s %d", verb, path, result.Code)
					}
				}
			}
			var count int
			if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_sessions`).Scan(&count); err != nil || count != 0 {
				t.Fatal("management minted account authority", err)
			}
		})
	}
}
