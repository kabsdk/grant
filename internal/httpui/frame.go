package httpui

import (
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"
	"time"
)

// The frame every management page shares: the top bar's marked item, the
// theme the account menu chose, and the one-time message after an action.

// icons are Lucide outlines (ISC licence), drawn in the colour of the text
// around them.
var icons = map[string]string{
	"search":  `<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>`,
	"chev":    `<path d="m9 18 6-6-6-6"/>`,
	"left":    `<path d="m15 18-6-6 6-6"/>`,
	"down":    `<path d="m6 9 6 6 6-6"/>`,
	"plus":    `<path d="M5 12h14"/><path d="M12 5v14"/>`,
	"sync":    `<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>`,
	"copy":    `<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>`,
	"x":       `<path d="M18 6 6 18"/><path d="m6 6 12 12"/>`,
	"ban":     `<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>`,
	"archive": `<rect width="20" height="5" x="2" y="3" rx="1"/><path d="M4 8v11a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/>`,
	"send":    `<path d="M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z"/><path d="m21.854 2.147-10.94 10.939"/>`,
	"eyeoff":  `<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>`,
	"back":    `<path d="M19 12H5"/><path d="m12 19-7-7 7-7"/>`,
	"out":     `<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>`,
	"account": `<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>`,
	"pen":     `<path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/>`,
	"sun":     `<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>`,
	"moon":    `<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>`,
	"monitor": `<rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>`,
	"key":     `<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>`,
}

// icon draws one icon; extra classes follow the name.
func icon(name string, classes ...string) template.HTML {
	class := "ic"
	if len(classes) > 0 {
		class += " " + strings.Join(classes, " ")
	}
	return template.HTML(`<svg class="` + class + `" viewBox="0 0 24 24" aria-hidden="true">` + icons[name] + `</svg>`)
}

// navFor names the top bar item a path belongs to. Pages of one person or
// service account set their own, since both live under /users.
func navFor(path string) string {
	for _, item := range []struct{ prefix, nav string }{
		{"/people", "people"}, {"/service-accounts", "service-accounts"}, {"/users", "people"},
		{"/groups", "groups"}, {"/roles", "roles"}, {"/services", "services"}, {"/domains", "domains"},
		{"/delegations", "domains"}, {"/requests", "requests"}, {"/approvals", "requests"}, {"/activity", "activity"},
		{"/operations/ldap/explorer", "explorer"}, {"/operations/ldap", "sync"}, {"/settings/password-rules", "rules"},
	} {
		if path == item.prefix || strings.HasPrefix(path, item.prefix+"/") {
			return item.nav
		}
	}
	return ""
}

func (u *UI) themeCookieName() string {
	if u.secureCookies {
		return "__Host-grant_theme"
	}
	return "grant_theme"
}

func (u *UI) flashCookieName() string {
	if u.secureCookies {
		return "__Host-grant_flash"
	}
	return "grant_flash"
}

// theme is the account menu's choice: light, dark, or empty for the system's.
func (u *UI) theme(r *http.Request) string {
	if c, err := r.Cookie(u.themeCookieName()); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

// setTheme keeps the choice for a year; System forgets it.
func (u *UI) setTheme(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	value := r.PostForm.Get("theme")
	cookie := &http.Cookie{Name: u.themeCookieName(), Value: value, Path: "/", HttpOnly: true, Secure: u.secureCookies, SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600}
	if value != "light" && value != "dark" {
		cookie.Value, cookie.MaxAge = "", -1
	}
	http.SetCookie(w, cookie)
	http.Redirect(w, r, safeNext(r.PostForm.Get("next")), http.StatusSeeOther)
}

// flash keeps a message for the next page, which shows it once.
func (u *UI) flash(w http.ResponseWriter, message string) {
	http.SetCookie(w, &http.Cookie{Name: u.flashCookieName(), Value: base64.RawURLEncoding.EncodeToString([]byte(message)),
		Path: "/", HttpOnly: true, Secure: u.secureCookies, SameSite: http.SameSiteStrictMode, MaxAge: 60})
}

// takeFlash reads the message an action left and clears it.
func (u *UI) takeFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(u.flashCookieName())
	if err != nil || c.Value == "" {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: u.flashCookieName(), Value: "", Path: "/", HttpOnly: true, Secure: u.secureCookies, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(0, 0)})
	message, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(message) > 500 {
		return ""
	}
	return string(message)
}

// done sends the browser to next with a message for it.
func (u *UI) done(w http.ResponseWriter, r *http.Request, next, message string) {
	if message != "" {
		u.flash(w, message)
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
