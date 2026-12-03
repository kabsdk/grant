// Package accounthttp serves the public selfservice pages. It runs inside the
// grant process on its own listener and imports no management code.
package accounthttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"grant/internal/accountconfig"
	p "grant/internal/accountprotocol"
	"grant/web"
)

type Handler struct {
	config   accountconfig.Config
	backend  Commands
	slots    chan struct{}
	refusals refusalLog
	budget   visitorBudget
}

// refusalLog says in the log why My account refused a request. Anyone can send
// one, so each rule is logged at most once a minute.
type refusalLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (l *refusalLog) record(rule, detail string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.last[rule]) < time.Minute {
		return
	}
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	l.last[rule] = now
	log.Printf("selfservice: refused a request with 403: %s%s", rule, detail)
}

// The rules a request can break. They name settings and headers, never a
// value the visitor sent.
const (
	refusedAddress   = "its address could not be read"
	refusedHost      = "its Host header isn't selfservice_ui.public_url's host"
	refusedScheme    = "it didn't arrive over the scheme of selfservice_ui.public_url"
	refusedPeer      = "it came from an address outside selfservice_ui.trusted_proxies"
	refusedForwarded = "it has a Forwarded header"
	refusedExtra     = "it has an X-Forwarded header Grant doesn't accept"
	refusedProto     = "it needs exactly one X-Forwarded-Proto with public_url's scheme"
	refusedFwdHost   = "it needs exactly one X-Forwarded-Host with public_url's host"
	refusedFor       = "it needs an X-Forwarded-For of addresses, the visitor's last outside selfservice_ui.trusted_proxies"
)

// New serves the selfservice pages. A nil backend serves only the
// "not enabled" page, the stylesheet and readiness.
func New(config accountconfig.Config, backend Commands) *Handler {
	return &Handler{config: config, backend: backend, slots: make(chan struct{}, config.Concurrency)}
}

// Password writes may take one bounded LDAP attempt; every other page is quick.
var slowRoutes = map[string]bool{"/account/password": true, "/reset-password/complete": true, "/enroll/complete": true}

// ClientIP finds the visitor's address. Behind a reverse proxy, the peer must
// be a trusted proxy, and the visitor is the last X-Forwarded-For address
// outside trusted_proxies: read from the right, every trusted address is a
// proxy that passed the request on, such as a CDN in front of the reverse
// proxy. When every address is trusted, the visitor is itself in
// trusted_proxies, such as a probe beside the proxy, and is the first one: no
// address outside trusted_proxies wrote any of them. RFC Forwarded is
// deliberately unsupported. Without a trusted proxy
// the visitor is the peer, and forwarding fields are ignored: some corporate
// proxies add them to ordinary requests.
func ClientIP(r *http.Request, c accountconfig.Config) (netip.Addr, bool) {
	ip, rule, _ := clientIP(r, c)
	return ip, rule == ""
}

// clientIP also says which rule a refused request broke, and any detail worth
// logging: the proxy's address, or the name of a header it should remove.
func clientIP(r *http.Request, c accountconfig.Config) (ip netip.Addr, rule, detail string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, refusedAddress, ""
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, refusedAddress, ""
	}
	if len(c.TrustedProxies) == 0 {
		if r.Host != c.Host {
			return netip.Addr{}, refusedHost, ""
		}
		if (r.TLS == nil) != c.PlainHTTP {
			return netip.Addr{}, refusedScheme, ""
		}
		return peer.Unmap(), "", ""
	}
	if !trustedProxy(peer.Unmap(), c) {
		return netip.Addr{}, refusedPeer, ": " + peer.Unmap().String()
	}
	if r.Host != c.Host {
		return netip.Addr{}, refusedHost, ""
	}
	if len(r.Header.Values("Forwarded")) != 0 {
		return netip.Addr{}, refusedForwarded, ""
	}
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") && name != "X-Forwarded-For" && name != "X-Forwarded-Proto" && name != "X-Forwarded-Host" {
			return netip.Addr{}, refusedExtra, ": " + strconv.Quote(name)
		}
	}
	scheme := "https"
	if c.PlainHTTP {
		scheme = "http"
	}
	if len(r.Header.Values("X-Forwarded-Proto")) != 1 || r.Header.Get("X-Forwarded-Proto") != scheme {
		return netip.Addr{}, refusedProto, ""
	}
	if len(r.Header.Values("X-Forwarded-Host")) != 1 || r.Header.Get("X-Forwarded-Host") != c.Host {
		return netip.Addr{}, refusedFwdHost, ""
	}
	// One header or several, each a comma-separated list, as proxies that
	// append write them. Every entry must be an address: a chain with a
	// value Grant can't read can't be trusted from that point on.
	var chain []string
	for _, value := range r.Header.Values("X-Forwarded-For") {
		chain = append(chain, strings.Split(value, ",")...)
	}
	if len(chain) == 0 {
		return netip.Addr{}, refusedFor, ""
	}
	var address netip.Addr
	for i := len(chain) - 1; i >= 0; i-- {
		parsed, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil || parsed.Zone() != "" {
			return netip.Addr{}, refusedFor, ""
		}
		address = parsed.Unmap()
		if !trustedProxy(address, c) {
			break
		}
	}
	return address, "", ""
}

// trustedProxy reports whether address is in selfservice_ui.trusted_proxies.
func trustedProxy(address netip.Addr, c accountconfig.Config) bool {
	for _, prefix := range c.TrustedProxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// staticAssets are the only files My account serves, with their types.
var staticAssets = map[string]struct{ file, contentType string }{
	"/static/account.css": {"static/account.css", "text/css; charset=utf-8"},
	"/static/account.js":  {"static/account.js", "text/javascript; charset=utf-8"},
}

var routes = map[string]string{
	"/static/account.css": "GET", "/static/account.js": "GET",
	"/": "GET", "/login": "GET POST", "/logout": "POST", "/account": "GET",
	"/login/oidc": "POST", "/login/oidc/callback": "GET",
	"/account/profile": "GET POST", "/account/session": "POST",
	"/account/services": "GET", "/account/services/request": "POST", "/account/services/withdraw": "POST", "/account/email": "GET POST", "/account/password": "GET POST",
	"/forgot-password": "GET POST", "/reset-password": "GET", "/enroll": "GET", "/ready": "GET",
	"/reset-password/status": "POST", "/reset-password/prove": "POST", "/reset-password/complete": "POST", "/reset-password/confirmation.js": "GET",
	"/enroll/prove": "POST", "/enroll/complete": "POST", "/enroll/confirmation.js": "GET",
	"/email/verify": "POST", "/email/confirm": "GET POST", "/email/confirm/link": "POST", "/email/confirm/continue": "GET", "/email/verification/cancel": "POST", "/email/confirmation.js": "GET",
	"/email/change": "POST", "/email/change/resend": "POST", "/email/change/cancel": "POST", "/email/change/activate": "POST",
	"/email/cancel-link": "GET POST",
}

// crossSiteSubresource reports whether another site's page is loading this
// address as part of itself, as an image, script, frame or fetch, instead of
// sending the person here. The session cookies are SameSite=Strict, so such
// a request never carries one: answering it would start a new pre-sign-in
// session every time, and a page full of them would use up the visitor's
// own allowance and lock them out of signing in. Browsers say what a request
// is for in the Fetch Metadata headers, which a page cannot set or change.
// Following a link or a bookmark is a document navigation and stays allowed,
// and so does every request without these headers: older browsers and
// command-line tools.
func crossSiteSubresource(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") != "cross-site" {
		return false
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest != "document"
	}
	// The first browsers with Fetch Metadata sent no Sec-Fetch-Dest.
	return r.Header.Get("Sec-Fetch-Mode") != "navigate"
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Every page may run /static/account.js, for the live password checks.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	// Native HTML form submissions need their real Origin. Proof tokens live
	// in fragments/bodies, and same-origin sends no referrer outside the portal.
	w.Header().Set("Referrer-Policy", "same-origin")
	if !p.HeadersWithinBound(r) {
		http.Error(w, "Request too large.", http.StatusRequestEntityTooLarge)
		return
	}
	if len(h.config.TrustedProxies) == 0 && r.Host != h.config.Host && r.Method == http.MethodGet {
		// Reached directly under another name, such as localhost instead of
		// 127.0.0.1: send the browser to the real one.
		http.Redirect(w, r, h.config.Origin+"/", http.StatusFound)
		return
	}
	visitor, rule, detail := clientIP(r, h.config)
	if rule != "" {
		h.refusals.record(rule, detail, time.Now())
		http.Error(w, "Unavailable.", http.StatusForbidden)
		return
	}
	// Only the single sign-on callback carries a query: the provider's answer.
	if r.URL.RawQuery != "" && (r.URL.Path != "/login/oidc/callback" || len(r.URL.RawQuery) > 4096) || r.URL.RawPath != "" || r.URL.IsAbs() || len(r.Trailer) != 0 {
		http.Error(w, "Invalid request.", 400)
		return
	}
	if r.Method != "GET" {
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != h.config.Origin {
			http.Error(w, "Invalid origin.", http.StatusForbidden)
			return
		}
	} else if origin := r.Header.Values("Origin"); len(origin) > 1 || len(origin) == 1 && origin[0] != h.config.Origin {
		http.Error(w, "Invalid origin.", http.StatusForbidden)
		return
	}
	method, known := routes[r.URL.Path]
	if !known || !strings.Contains(" "+method+" ", " "+r.Method+" ") {
		http.Error(w, "Not found.", 404)
		return
	}
	// /ready is for load balancers and starts no session.
	if r.Method == "GET" && r.URL.Path != "/ready" && crossSiteSubresource(r) {
		http.Error(w, "Cross-site request refused.", http.StatusForbidden)
		return
	}
	if r.ContentLength > p.MaxRequest {
		http.Error(w, "Request too large.", http.StatusRequestEntityTooLarge)
		return
	}
	// Before a slot: one visitor may not take the slots from everyone else
	// (visitorBudget says why).
	if !h.budget.allow(visitor, time.Now()) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too many requests.", http.StatusTooManyRequests)
		return
	}
	// Also before a slot: the whole body. A client that sends its body slowly
	// would otherwise hold a slot until the server's ReadTimeout, and the
	// selfservice_ui.concurrency default of 4 such requests shut My account
	// for everyone. Reading here costs that client its own connection
	// (selfservice_ui.max_connections) and at most MaxRequest of memory, and
	// form() reads this copy. Only POST has a body; routes allow no other
	// method that would.
	if r.Method == http.MethodPost {
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.MaxRequest))
		if err != nil {
			if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
				http.Error(w, "Request too large.", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Invalid request.", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	if asset, ok := staticAssets[r.URL.Path]; ok {
		body, err := web.Assets.ReadFile(asset.file)
		if err != nil {
			http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", asset.contentType)
		w.Write(body)
		return
	}
	if r.URL.Path == "/ready" {
		// Ready needs PostgreSQL and this release's schema, so a load balancer
		// stops sending people here until both are back. Liveness is the
		// process's management /api/v1/health, which needs neither.
		if h.backend != nil && h.backend.Ready(r.Context()) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(204)
		return
	}
	if h.backend != nil {
		budget := 8 * time.Second
		if slowRoutes[r.URL.Path] {
			budget = 20 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), budget)
		defer cancel()
		h.browser(w, r.WithContext(ctx), h.backend)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(503)
	io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Grant account</title><h1>Grant account</h1><p>My account is not enabled yet.</p></html>`)
}

func Server(address string, handler http.Handler) *http.Server {
	return &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second,
		WriteTimeout: 25 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: p.MaxHeaders,
		ErrorLog: log.New(os.Stderr, "selfservice: ", log.LstdFlags)}
}
