package httpui

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/ldapreconcile"
	"grant/web"
)

func TestHomeAndSecurityHeaders(t *testing.T) {
	h, err := New((*application.Service)(nil))
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "Domains") || !strings.Contains(rr.Body.String(), "Approvals") {
		t.Fatal("missing home page")
	}
	if rr.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP")
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Fatal("missing CSRF cookie")
	}
	cookie := rr.Result().Cookies()[0]
	if cookie.Name != "__Host-grant_csrf" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("insecure production CSRF cookie: %+v", cookie)
	}
}

func TestManagementDoesNotExposeSelfService(t *testing.T) {
	h, err := New(nil, Config{SecureCookies: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/my-account", "/my-account/profile", "/my-account/oidc/callback", "/account", "/forgot-password", "/reset-password", "/enroll"} {
		for _, method := range []string{"GET", "POST"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusNotFound {
				t.Fatalf("management exposed %s %s: %d", method, path, w.Code)
			}
		}
	}
}

func TestLDAPExplorerRendersReadOnlySnapshot(t *testing.T) {
	h, err := New((*application.Service)(nil), Config{LDAPExplorer: func(context.Context) (ldapreconcile.ExplorerSnapshot, error) {
		return ldapreconcile.ExplorerSnapshot{
			Endpoint: "ldap://directory.test", UsersBaseDN: "ou=people,dc=example", GroupsBaseDN: "ou=groups,dc=example",
			Users:  []ldapreconcile.ExplorerUser{{DN: "uid=alice,ou=people,dc=example", Username: "alice", DisplayName: "Alice"}},
			Groups: []ldapreconcile.ExplorerGroup{{DN: "cn=g_readers,ou=groups,dc=example", Name: "g_readers", Members: []string{"uid=alice,ou=people,dc=example"}, Managed: true}},
		}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/operations/ldap/explorer", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	for _, want := range []string{
		"LDAP explorer", "Directory tree", `role="tree"`, "dc=example", "ou=groups", "g_readers",
		"cn=g_readers,ou=groups,dc=example", "uid=alice,ou=people,dc=example", "Read-only",
		`src="/static/ldap_explorer.js"`,
	} {
		if !strings.Contains(rr.Body.String(), want) {
			t.Fatalf("LDAP explorer response is missing %q: %s", want, rr.Body.String())
		}
	}
}

func TestSafeNextRejectsExternalRedirects(t *testing.T) {
	for _, value := range []string{"https://attacker.example", "//attacker.example", `/\\attacker.example`, "login"} {
		if got := safeNext(value); got != "/" {
			t.Fatalf("safeNext(%q)=%q", value, got)
		}
	}
	if got := safeNext("/requests?after=one"); got != "/requests?after=one" {
		t.Fatalf("safe internal next=%q", got)
	}
}

func TestMutationWithoutCSRFIsRejectedBeforeApplication(t *testing.T) {
	h, err := New((*application.Service)(nil))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/users/new", strings.NewReader("name=alice&display_name=Alice"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestCreateFormEscapesSubmittedValues(t *testing.T) {
	h, err := New((*application.Service)(nil))
	if err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/users/new", nil))
	cookie := get.Result().Cookies()[0]
	body := "csrf_token=" + cookie.Value + "&name=%21&display_name=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	req := httptest.NewRequest(http.MethodPost, "/users/new", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	// Invalid punctuation in the username is rejected before the nil application needs a database.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if strings.Contains(rr.Body.String(), "<script>alert") || !strings.Contains(rr.Body.String(), "&lt;script&gt;") {
		t.Fatalf("value was not safely escaped: %s", rr.Body.String())
	}
}

// The set-password checkbox appears only when creating a person on a Grant
// that can send mail, and it starts unticked: Grant never emails by default.
func TestCreateFormOffersPasswordLinkOnlyWhenMailWorks(t *testing.T) {
	tpl, err := template.New("").Funcs(templateFuncs).ParseFS(web.Assets, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	u := &UI{tpl: tpl}
	form := func(data formData) string {
		t.Helper()
		rr := httptest.NewRecorder()
		u.render(rr, httptest.NewRequest(http.MethodGet, "/users/new", nil), http.StatusOK, "resource_form", page{Data: data})
		return rr.Body.String()
	}
	checkbox := regexp.MustCompile(`<input type="checkbox" name="send_password_link"[^>]*>`)
	if input := checkbox.FindString(form(formData{Kind: "user", PasswordLinks: true})); input == "" || strings.Contains(input, "checked") {
		t.Fatal("checkbox missing or ticked by default:", input)
	}
	if input := checkbox.FindString(form(formData{Kind: "user", PasswordLinks: true, SendPasswordLink: true})); !strings.Contains(input, "checked") {
		t.Fatal("the creator's choice was lost when the form came back:", input)
	}
	for name, data := range map[string]formData{
		"no mail": {Kind: "user"},
		"editing": {Kind: "user", PasswordLinks: true, Edit: true},
	} {
		if strings.Contains(form(data), "send_password_link") {
			t.Fatal("checkbox offered:", name)
		}
	}
}
