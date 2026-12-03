package accounthttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"grant/internal/accountconfig"
	p "grant/internal/accountprotocol"
	"grant/internal/listen"
)

// blockingBackend holds the first command until released.
type blockingBackend struct {
	Commands
	entered, release chan struct{}
}

func (b blockingBackend) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	close(b.entered)
	<-b.release
	return nil, errors.New("released")
}

// site is a selfservice configuration for a test.
func site(t *testing.T, s accountconfig.Settings) accountconfig.Config {
	t.Helper()
	if s.Listen.Address == "" {
		s.Listen = listen.Settings{Address: "127.0.0.1:8081"}
	}
	c, err := accountconfig.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func config(t *testing.T) accountconfig.Config {
	t.Helper()
	return site(t, accountconfig.Settings{PublicURL: "https://accounts.example.test", TrustedProxies: []string{"127.0.0.1/32"}, Concurrency: 1})
}
func request(path string) *http.Request {
	r := httptest.NewRequest("GET", path, nil)
	r.Host = "accounts.example.test"
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("X-Forwarded-Host", r.Host)
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", "192.0.2.4")
	return r
}
func TestPublicBoundaryAndProxyTrust(t *testing.T) {
	h := New(config(t), nil)
	for _, tc := range []struct {
		name, path string
		change     func(*http.Request)
		status     int
	}{
		{"ready", "/ready", nil, 204}, {"disabled", "/", nil, 503}, {"management", "/api/users", nil, 404}, {"internal", "/internal/account/v1/account", nil, 404},
		{"query redirect", "/?next=https://attacker.example", nil, 400},
		{"host", "/", func(r *http.Request) { r.Host = "attacker.example" }, 403},
		{"untrusted", "/", func(r *http.Request) { r.RemoteAddr = "192.0.2.1:50000" }, 403},
		{"chain", "/", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.4, 192.0.2.5") }, 503},
		{"visitor is a proxy", "/", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "127.0.0.1") }, 503},
		{"no visitor", "/", func(r *http.Request) { r.Header.Del("X-Forwarded-For") }, 403},
		{"duplicate", "/", func(r *http.Request) { r.Header.Add("X-Forwarded-Proto", "https") }, 403},
		{"forwarded", "/", func(r *http.Request) { r.Header.Set("Forwarded", "proto=https") }, 403},
		{"http", "/", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") }, 403},
		{"forged origin", "/account/profile", func(r *http.Request) { r.Method = "POST"; r.Header.Set("Origin", "https://attacker.example") }, 403},
		{"missing origin", "/account/profile", func(r *http.Request) { r.Method = "POST" }, 403},
		{"null origin", "/account/profile", func(r *http.Request) { r.Method = "POST"; r.Header.Set("Origin", "null") }, 403},
		{"valid origin", "/account/profile", func(r *http.Request) { r.Method = "POST"; r.Header.Set("Origin", "https://accounts.example.test") }, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(tc.path)
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d", w.Code)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "same-origin" {
				t.Fatal("missing redaction/cache policy")
			}
		})
	}
}

// A CDN in front of the reverse proxy appends its own address, so the visitor
// is the last address outside trusted_proxies, read from the right, or the
// first address when all of them are trusted.
func TestClientIPBehindProxyChain(t *testing.T) {
	c := site(t, accountconfig.Settings{PublicURL: "https://accounts.example.test", TrustedProxies: []string{"127.0.0.1/32", "198.51.100.0/24"}, Concurrency: 1})
	for _, tc := range []struct {
		name    string
		headers []string
		visitor string
	}{
		{"one address", []string{"192.0.2.4"}, "192.0.2.4"},
		{"through a CDN", []string{"192.0.2.4, 198.51.100.7"}, "192.0.2.4"},
		{"several headers", []string{"192.0.2.4", "198.51.100.7"}, "192.0.2.4"},
		{"spoofed start", []string{"203.0.113.9, 192.0.2.4, 198.51.100.7"}, "192.0.2.4"},
		{"IPv6", []string{"2001:db8::4, 198.51.100.7"}, "2001:db8::4"},
		{"IPv4 in IPv6", []string{"::ffff:192.0.2.4"}, "192.0.2.4"},
		{"visitor is a proxy", []string{"198.51.100.8, 198.51.100.7"}, "198.51.100.8"},
		{"visitor is the proxy", []string{"127.0.0.1"}, "127.0.0.1"},
		{"empty entry", []string{"192.0.2.4, , 198.51.100.7"}, ""},
		{"not an address", []string{"192.0.2.4, unknown"}, ""},
		{"zone", []string{"fe80::1%eth0"}, ""},
		{"none", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request("/")
			r.Header.Del("X-Forwarded-For")
			for _, h := range tc.headers {
				r.Header.Add("X-Forwarded-For", h)
			}
			ip, ok := ClientIP(r, c)
			if tc.visitor == "" {
				if ok {
					t.Fatalf("accepted %v", ip)
				}
				return
			}
			if !ok || ip.String() != tc.visitor {
				t.Fatalf("got %v, %v; want %s", ip, ok, tc.visitor)
			}
		})
	}
}

// sessionCounter counts the pre-sign-in sessions the pages start. Any
// command other than that and Ready panics, so a test notices it.
type sessionCounter struct {
	Commands
	started int
}

func (*sessionCounter) Ready(context.Context) error { return nil }
func (b *sessionCounter) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	b.started++
	return &p.PreauthIssued{Family: "preauthentication", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}

// Another site's page can make a visitor's browser request these pages as
// images, scripts or frames. Such requests carry no session cookie, so each
// would start a session and count against the visitor's own allowance.
func TestCrossSiteSubresourceRequestsStartNoSession(t *testing.T) {
	c := config(t)
	for _, tc := range []struct {
		name, path       string
		site, dest, mode string
		status, started  int
	}{
		// No Fetch Metadata: older browsers, probes and command-line tools.
		{"no headers", "/login", "", "", "", 200, 1},
		{"no headers, link page", "/reset-password", "", "", "", 200, 1},
		// People arriving: a link in webmail or on another site, a bookmark, a typed address.
		{"link on another site", "/login", "cross-site", "document", "navigate", 200, 1},
		{"link in webmail", "/reset-password", "cross-site", "document", "navigate", 200, 1},
		{"link in webmail, email approval", "/email/cancel-link", "cross-site", "document", "navigate", 200, 1},
		{"link, browser without Dest", "/login", "cross-site", "", "navigate", 200, 1},
		{"bookmark", "/login", "none", "document", "navigate", 200, 1},
		{"link in the same site", "/enroll", "same-site", "document", "navigate", 200, 1},
		{"own link", "/forgot-password", "same-origin", "document", "navigate", 200, 1},
		// Our own pages' stylesheet and scripts. A sibling site is left alone.
		{"own stylesheet", "/static/account.css", "same-origin", "style", "no-cors", 200, 0},
		{"own script", "/email/confirmation.js", "same-origin", "script", "no-cors", 200, 0},
		{"own script, reset", "/reset-password/confirmation.js", "same-origin", "script", "no-cors", 200, 0},
		{"own script, enrollment", "/enroll/confirmation.js", "same-origin", "script", "no-cors", 200, 0},
		{"same-site image", "/login", "same-site", "image", "no-cors", 200, 1},
		// Another site's page loading us as part of itself.
		{"image", "/login", "cross-site", "image", "no-cors", 403, 0},
		{"image, root", "/", "cross-site", "image", "no-cors", 403, 0},
		{"image, forgot password", "/forgot-password", "cross-site", "image", "no-cors", 403, 0},
		{"image, reset link", "/reset-password", "cross-site", "image", "no-cors", 403, 0},
		{"image, welcome link", "/enroll", "cross-site", "image", "no-cors", 403, 0},
		{"image, email confirmation", "/email/confirm", "cross-site", "image", "no-cors", 403, 0},
		{"image, email approval", "/email/cancel-link", "cross-site", "image", "no-cors", 403, 0},
		{"image, signed-in page", "/account", "cross-site", "image", "no-cors", 403, 0},
		{"script", "/login", "cross-site", "script", "no-cors", 403, 0},
		{"stylesheet", "/static/account.css", "cross-site", "style", "no-cors", 403, 0},
		{"frame", "/login", "cross-site", "iframe", "navigate", 403, 0},
		{"fetch", "/login", "cross-site", "empty", "no-cors", 403, 0},
		{"browser without Dest", "/login", "cross-site", "", "no-cors", 403, 0},
		{"frame, browser without Dest", "/login", "cross-site", "", "nested-navigate", 403, 0},
		{"cross-site and nothing more", "/login", "cross-site", "", "", 403, 0},
		// Unchanged whatever the headers say.
		{"ready", "/ready", "cross-site", "empty", "no-cors", 204, 0},
		{"unknown route", "/nowhere", "cross-site", "image", "no-cors", 404, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &sessionCounter{}
			r := request(tc.path)
			for name, value := range map[string]string{"Sec-Fetch-Site": tc.site, "Sec-Fetch-Dest": tc.dest, "Sec-Fetch-Mode": tc.mode} {
				if value != "" {
					r.Header.Set(name, value)
				}
			}
			w := httptest.NewRecorder()
			New(c, b).ServeHTTP(w, r)
			if w.Code != tc.status || b.started != tc.started {
				t.Fatalf("status %d, sessions started %d", w.Code, b.started)
			}
			if w.Code == 403 && len(w.Result().Cookies()) != 0 {
				t.Fatal("refused request was given a cookie")
			}
		})
	}
}
func TestConcurrencyBudget(t *testing.T) {
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c := config(t)
	h := New(c, blockingBackend{entered: entered, release: release})
	go func() { defer close(done); h.ServeHTTP(httptest.NewRecorder(), request("/login")) }()
	<-entered
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/"))
	if w.Code != 503 {
		t.Fatal("budget not enforced")
	}
	close(release)
	<-done
}
func TestSecureCookiesAndFixedRedirects(t *testing.T) {
	for family, name := range cookieNames {
		c, err := Cookie(family, p.Secret(strings.Repeat("A", 43)), time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if c.Name != name || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" {
			t.Fatal("unsafe cookie policy")
		}
		// Only single sign-on's correlation must survive the provider's
		// redirect back; every credential stays Strict.
		want := http.SameSiteStrictMode
		if family == p.OIDCCorrelationFamily {
			want = http.SameSiteLaxMode
		}
		if c.SameSite != want {
			t.Fatal("wrong same-site policy")
		}
	}
	for _, s := range []string{"https://attacker.example", "//attacker.example", "/api/users", "/%2f%2fattacker.example", "/account?next=x", "/account\r\nLocation: x"} {
		if Redirect(httptest.NewRecorder(), request("/"), s) == nil {
			t.Fatal("unsafe redirect accepted")
		}
	}
}

func TestPlainHTTPTransportAndCookieFamilies(t *testing.T) {
	c := site(t, accountconfig.Settings{PublicURL: "http://127.0.0.1:8081", TrustedProxies: []string{"127.0.0.1/32"}})
	h := New(c, nil)
	r := request("/ready")
	r.Host = c.Host
	r.Header.Set("X-Forwarded-Host", c.Host)
	r.Header.Set("X-Forwarded-Proto", "http")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal("development HTTP proxy rejected", w.Code)
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if _, ok := ClientIP(r, c); ok {
		t.Fatal("mismatched forwarding scheme accepted")
	}
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Method, r.URL.Path = "POST", "/account/profile"
	r.Header.Set("Origin", "http://localhost:8081")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("foreign HTTP origin accepted")
	}
	for family := range cookieNames {
		cookie, err := h.cookie(family, p.Secret(strings.Repeat("A", 43)), time.Now().Add(time.Minute))
		if err != nil || cookie.Secure || strings.HasPrefix(cookie.Name, "__Host-") || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" {
			t.Fatal("invalid development cookie policy", err)
		}
		r := request("/")
		r.AddCookie(cookie)
		if _, err = h.readCookie(r, family); err != nil {
			t.Fatal("development credential refused")
		}
		r.AddCookie(cookie)
		if _, err = h.readCookie(r, family); err == nil {
			t.Fatal("ambiguous development credential accepted")
		}
		w := httptest.NewRecorder()
		h.clearCookie(w, family)
		cleared := w.Result().Cookies()[0]
		if cleared.Name != cookie.Name || cleared.Secure || cleared.MaxAge != -1 {
			t.Fatal("development logout did not clear its cookie")
		}
	}
}

type readinessBackend struct {
	Commands
	err error
}

func (b readinessBackend) Ready(context.Context) error { return b.err }

func TestReadyAnswersOnlyWhileTheDatabaseIsReady(t *testing.T) {
	c := config(t)
	for _, tc := range []struct {
		err    error
		status int
	}{{nil, 204}, {errors.New("database unavailable"), 503}} {
		w := httptest.NewRecorder()
		New(c, readinessBackend{err: tc.err}).ServeHTTP(w, request("/ready"))
		if w.Code != tc.status {
			t.Fatalf("ready with %v: %d", tc.err, w.Code)
		}
	}
}

func TestDirectVisitorsWithoutAProxy(t *testing.T) {
	listener, err := listen.New("selfservice_ui", "127.0.0.1", 8443, "/cert.pem", "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	c := site(t, accountconfig.Settings{PublicURL: "https://accounts.example.test", Listen: listener})
	h := New(c, nil)
	direct := func() *http.Request {
		r := httptest.NewRequest("GET", "/ready", nil)
		r.Host = "accounts.example.test"
		r.RemoteAddr = "198.51.100.7:40000"
		r.TLS = &tls.ConnectionState{}
		return r
	}
	r := direct()
	r.Header.Set("X-Forwarded-For", "192.0.2.4")
	r.Header.Set("Forwarded", "for=192.0.2.4")
	if ip, ok := ClientIP(r, c); !ok || ip.String() != "198.51.100.7" {
		t.Fatal("visitor address not taken from the connection", ip, ok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal("direct visitor refused", w.Code)
	}
	r = direct()
	r.TLS = nil
	if _, ok := ClientIP(r, c); ok {
		t.Fatal("plain HTTP accepted on a TLS site")
	}
	r = direct()
	r.Host = "198.51.100.1"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Location") != "https://accounts.example.test/" {
		t.Fatal("other host name not sent to the real one", w.Code, w.Header().Get("Location"))
	}
	r.Method = "POST"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("form sent to another host name accepted", w.Code)
	}
	// The redirect still comes before the cross-site check.
	r = direct()
	r.Host = "198.51.100.1"
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Sec-Fetch-Dest", "image")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 302 || w.Header().Get("Location") != "https://accounts.example.test/" {
		t.Fatal("other host name not sent to the real one", w.Code, w.Header().Get("Location"))
	}
}

// A refused request says why in the log, without what the visitor sent, and
// no rule can fill the log.
func TestRefusalsAreLoggedOnceAMinutePerRule(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	h := New(config(t), nil)
	send := func(change func(*http.Request)) {
		t.Helper()
		r := request("/")
		change(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || strings.TrimSpace(w.Body.String()) != "Unavailable." {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
	}
	for range 3 {
		send(func(r *http.Request) { r.Header.Set("X-Forwarded-Port", "secret-value") })
	}
	send(func(r *http.Request) { r.Header.Set("X-Forwarded-For", "not-an-address-secret-value") })
	send(func(r *http.Request) { r.RemoteAddr = "192.0.2.1:50000" })
	text := logged.String()
	for _, want := range []string{`"X-Forwarded-Port"`, "X-Forwarded-For of addresses", "outside selfservice_ui.trusted_proxies: 192.0.2.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("the log lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "X-Forwarded-Port") != 1 {
		t.Errorf("one rule logged more than once in a minute:\n%s", text)
	}
	if strings.Contains(text, "secret-value") {
		t.Errorf("the log shows what the visitor sent:\n%s", text)
	}
	before := strings.Count(logged.String(), "refused")
	h.refusals.record(refusedExtra, "", time.Now().Add(2*time.Minute))
	if strings.Count(logged.String(), "refused") != before+1 {
		t.Error("the rule wasn't logged again after a minute")
	}
}
