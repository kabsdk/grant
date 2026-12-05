package httpui

import (
	"context"
	"crypto/subtle"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/listen"
)

type uiIdentityValue struct {
	Principal application.Principal
	// Anywhere holds the actions the user's ownerships and delegations allow in at
	// least one place. It only decides which links and buttons appear; every
	// command checks its own scope.
	Anywhere map[string]bool
	// IsAdmin marks a root owner: LDAP operations and the whole audit log.
	IsAdmin bool
}

type uiIdentityKey struct{}

type loginData struct {
	Username     string
	Next         string
	Method       string
	ProviderName string
	BreakGlass   bool
	// RecoveryHint: administrator was typed into the normal form.
	RecoveryHint bool
}

func uiIdentity(ctx context.Context) (uiIdentityValue, bool) {
	identity, ok := ctx.Value(uiIdentityKey{}).(uiIdentityValue)
	return identity, ok
}

func (u *UI) sessionCookieName() string {
	if u.secureCookies {
		return "__Host-grant_session"
	}
	return "grant_session"
}

func (u *UI) csrfCookieName() string {
	if u.secureCookies {
		return "__Host-grant_csrf"
	}
	return "grant_csrf"
}

// browserCookieName keeps a known browser's token: a browser that signed in
// before may still try a password while others' guesses lock the name.
func (u *UI) browserCookieName() string {
	if u.secureCookies {
		return "__Host-grant_browser"
	}
	return "grant_browser"
}

func (u *UI) knownBrowser(r *http.Request) string {
	if cookie, err := r.Cookie(u.browserCookieName()); err == nil {
		return cookie.Value
	}
	return ""
}

// visitor is the address a request came from: the peer, or behind one of
// management_ui.trusted_proxies, the one its X-Forwarded-For names. A proxy
// that sends none leaves its visitors sharing its address, which is logged
// once.
func (u *UI) visitor(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	peer = peer.Unmap()
	if !listen.Trusted(peer, u.trustedProxies) {
		return peer.String()
	}
	if address, ok := listen.Visitor(r.Header.Values("X-Forwarded-For"), u.trustedProxies); ok {
		return address.String()
	}
	missingForwardedFor.Do(func() {
		log.Printf("management: the proxy at %s sent no X-Forwarded-For Grant can read, so its visitors share its address", peer)
	})
	return peer.String()
}

var missingForwardedFor sync.Once

func (u *UI) oidcStateCookieName() string {
	if u.secureCookies {
		return "__Host-grant_oidc_state"
	}
	return "grant_oidc_state"
}

// setOIDCStateCookie ties a sign-in to the browser that began it. It is Lax, not
// Strict, because the provider's redirect back is a cross-site navigation.
func (u *UI) setOIDCStateCookie(w http.ResponseWriter, state string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: u.oidcStateCookieName(), Value: state, Path: "/", MaxAge: maxAge,
		Secure: u.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func (u *UI) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     u.sessionCookieName(),
		Value:    token,
		Path:     "/",
		Secure:   u.secureCookies,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (u *UI) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     u.sessionCookieName(),
		Path:     "/",
		Secure:   u.secureCookies,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
}

func (u *UI) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(change.WithSource(r.Context(), "ui"))
		if strings.HasPrefix(r.URL.Path, "/my-account") || r.URL.Path == "/account" || strings.HasPrefix(r.URL.Path, "/reset-password") || r.URL.Path == "/forgot-password" || strings.HasPrefix(r.URL.Path, "/enroll") {
			http.NotFound(w, r)
			return
		}
		if u.app == nil || publicSignInPath(r.URL.Path) || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie(u.sessionCookieName())
		if err != nil {
			u.redirectToLogin(w, r)
			return
		}
		principal, err := u.app.AuthenticateWebSession(r.Context(), cookie.Value)
		if err != nil {
			u.clearSessionCookie(w)
			u.redirectToLogin(w, r)
			return
		}
		anywhere, err := u.app.PermissionsAnywhere(r.Context(), principal.UserID)
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		ctx := context.WithValue(r.Context(), uiIdentityKey{}, uiIdentityValue{
			Principal: principal, Anywhere: anywhere, IsAdmin: anywhere[application.ActionAdministerSystem]})
		ctx = change.WithActor(ctx, principal.UserID)
		ctx = change.WithCredential(ctx, "web_session", principal.CredentialID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func publicSignInPath(path string) bool {
	switch path {
	case "/login", "/login/break-glass", "/login/oidc", "/login/oidc/callback":
		return true
	default:
		return false
	}
}

func (u *UI) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	next := r.URL.RequestURI()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		next = "/"
	}
	http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
}

func safeNext(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, `\`) {
		return "/"
	}
	if parsed.Path == "/login" || strings.HasPrefix(parsed.Path, "/login/") {
		return "/"
	}
	return parsed.RequestURI()
}

func (u *UI) loginForm(w http.ResponseWriter, r *http.Request) {
	u.renderLogin(w, r, http.StatusOK, "", loginData{Next: safeNext(r.URL.Query().Get("next")), Method: u.signInMethod, ProviderName: u.providerName})
}

func (u *UI) login(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := loginData{Username: r.PostForm.Get("username"), Next: safeNext(r.PostForm.Get("next")), Method: u.signInMethod, ProviderName: u.providerName}
	if u.app == nil {
		u.renderLogin(w, r, http.StatusUnauthorized, "Wrong username or password.", data)
		return
	}
	if u.signInMethod == application.SignInOIDC {
		u.renderLogin(w, r, http.StatusUnauthorized, "Use single sign-on, or Recovery sign in for administrator.", data)
		return
	}
	session, err := u.app.SignIn(r.Context(), application.PasswordAttempt{Username: data.Username, Password: r.PostForm.Get("password"),
		Address: u.visitor(r), KnownBrowser: u.knownBrowser(r)})
	if err != nil {
		if !u.signInRefused(w, r, err, data) {
			u.appError(w, r, err, "/login")
		}
		return
	}
	u.finishLogin(w, r, session, data.Next)
}

// signInRefused shows a refusal on the sign-in page, where the person can
// act on it: a wrong password, a locked username, too many attempts from
// one network, an unreachable directory. It reports false for other errors.
func (u *UI) signInRefused(w http.ResponseWriter, r *http.Request, err error, data loginData) bool {
	switch {
	case application.IsKind(err, application.KindUnauthorized):
		if !data.BreakGlass && strings.EqualFold(strings.TrimSpace(data.Username), application.BreakGlassUsername) {
			data.RecoveryHint = true
			u.renderLogin(w, r, http.StatusUnauthorized, "", data)
			return true
		}
		u.renderLogin(w, r, http.StatusUnauthorized, "Wrong username or password.", data)
	case application.IsKind(err, application.KindRateLimited):
		u.renderLogin(w, r, http.StatusTooManyRequests, err.Error(), data)
	case application.IsKind(err, application.KindUnavailable):
		u.renderLogin(w, r, http.StatusServiceUnavailable, err.Error(), data)
	default:
		return false
	}
	return true
}

func (u *UI) breakGlassForm(w http.ResponseWriter, r *http.Request) {
	u.renderLogin(w, r, http.StatusOK, "", loginData{Username: application.BreakGlassUsername,
		Next: safeNext(r.URL.Query().Get("next")), Method: u.signInMethod, ProviderName: u.providerName, BreakGlass: true})
}

func (u *UI) breakGlassLogin(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := loginData{Username: r.PostForm.Get("username"), Next: safeNext(r.PostForm.Get("next")),
		Method: u.signInMethod, ProviderName: u.providerName, BreakGlass: true}
	if u.app == nil {
		u.renderLogin(w, r, http.StatusUnauthorized, "Wrong username or password.", data)
		return
	}
	session, err := u.app.SignInBreakGlass(r.Context(), application.PasswordAttempt{Username: data.Username, Password: r.PostForm.Get("password"),
		Address: u.visitor(r), KnownBrowser: u.knownBrowser(r)})
	if err != nil {
		if !u.signInRefused(w, r, err, data) {
			u.appError(w, r, err, "/login/break-glass")
		}
		return
	}
	u.finishLogin(w, r, session, data.Next)
}

func (u *UI) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if u.app == nil || u.signInMethod != application.SignInOIDC {
		http.NotFound(w, r)
		return
	}
	attempt, err := u.app.BeginOIDCSignIn(r.Context(), safeNext(r.URL.Query().Get("next")))
	if err != nil {
		u.appError(w, r, err, "/login")
		return
	}
	u.setOIDCStateCookie(w, attempt.State, oidcStateCookieSeconds)
	http.Redirect(w, r, attempt.URL, http.StatusSeeOther)
}

// oidcStateCookieSeconds matches how long a sign-in attempt lasts.
const oidcStateCookieSeconds = 10 * 60

func (u *UI) oidcCallback(w http.ResponseWriter, r *http.Request) {
	data := loginData{Method: u.signInMethod, ProviderName: u.providerName, Next: "/"}
	if u.app == nil || u.signInMethod != application.SignInOIDC {
		http.NotFound(w, r)
		return
	}
	cookie, err := r.Cookie(u.oidcStateCookieName())
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.URL.Query().Get("state"))) != 1 {
		u.renderLogin(w, r, http.StatusUnauthorized, "Single sign-on could not be completed. Start again from this page.", data)
		return
	}
	u.setOIDCStateCookie(w, "", -1)
	if r.URL.Query().Get("error") != "" {
		if err := u.app.RejectOIDCSignIn(application.WithVisitor(r.Context(), u.visitor(r)), r.URL.Query().Get("state")); err != nil {
			u.appError(w, r, err, "/login")
			return
		}
		u.renderLogin(w, r, http.StatusUnauthorized, "Single sign-on could not be completed.", data)
		return
	}
	session, next, err := u.app.CompleteOIDCSignIn(application.WithVisitor(r.Context(), u.visitor(r)), r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		if application.IsKind(err, application.KindUnauthorized) {
			u.renderLogin(w, r, http.StatusUnauthorized, "Single sign-on could not be completed.", data)
			return
		}
		u.appError(w, r, err, "/login")
		return
	}
	if session.Confirmation {
		u.done(w, r, safeNext(next), "Confirmed. You won't be asked again for 10 minutes.")
		return
	}
	u.finishLogin(w, r, session, safeNext(next))
}

func (u *UI) renderLogin(w http.ResponseWriter, r *http.Request, status int, message string, data loginData) {
	u.render(w, r, status, "login", page{Title: "Sign in", Error: message, Data: data})
}

func (u *UI) finishLogin(w http.ResponseWriter, r *http.Request, session application.WebSession, next string) {
	u.setSessionCookie(w, session.Token)
	if session.KnownBrowser != "" {
		http.SetCookie(w, &http.Cookie{Name: u.browserCookieName(), Value: session.KnownBrowser, Path: "/", MaxAge: 365 * 24 * 60 * 60,
			Secure: u.secureCookies, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	// Rotate the independent CSRF secret at the authentication boundary.
	http.SetCookie(w, &http.Cookie{Name: u.csrfCookieName(), Path: "/", Secure: u.secureCookies, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (u *UI) logout(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	if cookie, err := r.Cookie(u.sessionCookieName()); err == nil {
		if err := u.app.RevokeWebSession(r.Context(), cookie.Value); err != nil {
			u.appError(w, r, err, "/")
			return
		}
	}
	u.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// require shows a page only to users who may perform action somewhere.
// Commands still check the exact scope.
func (u *UI) require(action string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u.app == nil {
			next(w, r)
			return
		}
		if identity, ok := uiIdentity(r.Context()); !ok || !identity.Anywhere[action] {
			u.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

func (u *UI) forbidden(w http.ResponseWriter, r *http.Request) {
	u.render(w, r, http.StatusForbidden, "error", page{
		Title: "Forbidden", Error: "You may not do this.",
		Data: errorData{Heading: "Forbidden", Message: "You don't own a domain or hold a delegation that allows this.", BackURL: "/"},
	})
}
