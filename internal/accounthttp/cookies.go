package accounthttp

import (
	"errors"
	"net/http"
	"strings"
	"time"

	p "grant/internal/accountprotocol"
)

var cookieNames = map[p.Family]string{
	p.PreauthenticationFamily: "__Host-grant_account_preauth",
	p.AccountFamily:           "__Host-grant_account", p.ResetFamily: "__Host-grant_account_reset",
	p.EnrollmentFamily: "__Host-grant_account_enrollment", p.OIDCCorrelationFamily: "__Host-grant_account_oidc",
	p.KnownBrowserFamily: "__Host-grant_account_browser",
}

// sameSite is Strict for every cookie but single sign-on's correlation,
// which the browser must send when the provider redirects back.
func sameSite(family p.Family) http.SameSite {
	if family == p.OIDCCorrelationFamily {
		return http.SameSiteLaxMode
	}
	return http.SameSiteStrictMode
}

func Cookie(family p.Family, token p.Secret, expires time.Time) (*http.Cookie, error) {
	name, ok := cookieNames[family]
	if !ok || !p.ValidSecret(string(token)) || !expires.After(time.Now()) {
		return nil, errors.New("invalid account cookie")
	}
	return &http.Cookie{Name: name, Value: string(token), Path: "/", Secure: true, HttpOnly: true, SameSite: sameSite(family), Expires: expires}, nil
}

// Redirect permits only declared local browser destinations and never a
// caller-provided absolute, scheme-relative, encoded or query-bearing URL.
func Redirect(w http.ResponseWriter, r *http.Request, path string) error {
	if method, ok := routeMethods(path); !ok || !strings.Contains(" "+method+" ", " GET ") || path == "/ready" {
		return errors.New("invalid account destination")
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
	return nil
}

func readNamedCookie(r *http.Request, name string) (p.Secret, error) {
	var token p.Secret
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			count++
			token = p.Secret(c.Value)
		}
	}
	if count != 1 || !p.ValidSecret(string(token)) {
		return "", errors.New("invalid account cookie")
	}
	return token, nil
}

func (h *Handler) cookieName(family p.Family) string {
	name := cookieNames[family]
	if h.config.PlainHTTP {
		name = strings.TrimPrefix(name, "__Host-")
	}
	return name
}

func (h *Handler) cookie(family p.Family, token p.Secret, expires time.Time) (*http.Cookie, error) {
	cookie, err := Cookie(family, token, expires)
	if err == nil && h.config.PlainHTTP {
		cookie.Name = h.cookieName(family)
		cookie.Secure = false
	}
	return cookie, err
}

func (h *Handler) readCookie(r *http.Request, family p.Family) (p.Secret, error) {
	return readNamedCookie(r, h.cookieName(family))
}

func (h *Handler) clearCookie(w http.ResponseWriter, family p.Family) {
	http.SetCookie(w, &http.Cookie{Name: h.cookieName(family), Path: "/", Secure: !h.config.PlainHTTP, HttpOnly: true, SameSite: sameSite(family), MaxAge: -1, Expires: time.Unix(1, 0)})
}
