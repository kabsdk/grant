package httpui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"grant/internal/clock"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"grant/internal/application"
	"grant/internal/groups"
	"grant/internal/ldapreconcile"
	"grant/internal/roles"
	"grant/web"
)

type UI struct {
	app           *application.Service
	tpl           *template.Template
	secureCookies bool
	ldapExplorer  func(context.Context) (ldapreconcile.ExplorerSnapshot, error)
	ldapAccount   func(ctx context.Context, kind, username string) (ldapreconcile.AccountEntry, error)
	signInMethod  string
	providerName  string
	accountURL    string
	// peopleBaseDN and serviceAccountsBaseDN are where the sync writes
	// accounts; empty when LDAP is disabled.
	peopleBaseDN, serviceAccountsBaseDN string
	trustedProxies                      []netip.Prefix
}

type page struct {
	Title     string
	CSRF      string
	Error     string
	Data      any
	Actor     *application.Principal
	SignedOut bool
	// IsAdmin marks a root owner: LDAP operations and the whole audit log.
	IsAdmin bool
	// Can holds the actions allowed on the page's object; Anywhere those
	// allowed somewhere. They only decide which controls appear.
	Can, Anywhere map[string]bool
	// The frame: the marked top bar item (navFor unless a handler set it),
	// the page's own address for forms that come back to it, the account
	// menu's theme, the top bar's counts, the message an action left, and
	// where My account is (empty without one).
	Nav, Path, Theme string
	Frame            application.Frame
	Notice           string
	AccountURL       string
}

// formData fills the create and edit forms of users, groups, and roles.
type formData struct {
	Kind, Name, Domain, DisplayName, Email, Description, CancelURL string
	// EmailFixed says why the viewer may not change this person's email.
	EmailFixed string
	// Directory account fields of a user.
	UserKind, Surname, HomeDirectory, LoginShell string
	// DefaultHome and DefaultShell are what a new account gets when they're
	// left empty.
	DefaultHome, DefaultShell string
	// SendPasswordLink is the creator's choice to email a new person a
	// set-password link. PasswordLinks says whether Grant can send one.
	SendPasswordLink, PasswordLinks bool
	// Request settings of a group or role, and the GID a new group asks for.
	Requestable, DirectAdd bool
	ApprovalsRequired      int
	GIDNumber              string
	// SelfServicePasswordReset is a group's; only root owners see it as a
	// checkbox. PasswordResetShown says the submitted form had it.
	SelfServicePasswordReset, PasswordResetShown bool
	// TimeLimit of a group or role, empty for none; Longer are the groups
	// and roles that give an edited group for longer.
	TimeLimit string
	Longer    []application.Giver

	Domains  []application.Domain
	Edit     bool
	Revision int64
}
type errorData struct{ Heading, Message, BackURL string }

type userDetailData struct {
	application.UserDetail
	History historyData
	// Password is set for service accounts; PasswordKey says whether Grant
	// can make and show passwords.
	Password    *application.ServicePasswordStatus
	PasswordKey bool
	// PasswordActs are who last made and who last saw a service account's
	// password, for those who may read its history.
	PasswordActs *application.ServicePasswordActs
	// Tokens is set when the viewer may manage this user's API tokens.
	Tokens *apiTokenData
	// PasswordReset and EmailVerification say whether administrators can
	// email people a set-password or a verification link; ResetLink whether
	// they can make one to hand over.
	PasswordReset, EmailVerification, ResetLink bool
	// RecoveryRefusal says why the viewer may not change the person's email
	// or make them a reset link; empty when they may.
	RecoveryRefusal string
	// Manage is set when the viewer may manage this account; RootOnly says
	// why not, where they manage people but only a root owner manages it.
	Manage   bool
	RootOnly string
	// Offboarding is set for a disabled or retired person, for those who
	// manage them.
	Offboarding *application.Offboarding
}

type Config struct {
	// SecureCookies is false when management_ui.public_url is http://.
	SecureCookies bool
	// LDAPExplorer is nil when LDAP is disabled. Each call must use its own
	// short-lived directory connection because handlers may run concurrently.
	LDAPExplorer func(context.Context) (ldapreconcile.ExplorerSnapshot, error)
	// LDAPAccount reads one account's entry and groups for its page, on its
	// own connection; nil when LDAP is disabled.
	LDAPAccount func(ctx context.Context, kind, username string) (ldapreconcile.AccountEntry, error)
	// SignInMethod is empty for administrator-only recovery mode, or ldap/oidc.
	SignInMethod string
	ProviderName string
	// AccountURL is My account's address, for the account menu; empty when
	// Grant has no selfservice site.
	AccountURL string
	// PeopleBaseDN and ServiceAccountsBaseDN are where the sync writes
	// accounts, for the sync page; empty when LDAP is disabled.
	PeopleBaseDN, ServiceAccountsBaseDN string
	// TrustedProxies are management_ui.trusted_proxies.
	TrustedProxies []netip.Prefix
}

var templateFuncs = template.FuncMap{
	"icon": icon,
	// stamp, stampSeconds and clockTime show a moment in time_zone, named:
	// 2026-12-05 14:32 CET.
	"stamp":        func(t any) string { return timeIn(t, clock.Stamp) },
	"stampSeconds": func(t any) string { return timeIn(t, clock.StampSeconds) },
	// moment is a time in a column whose heading names the zone (zone).
	"moment":     func(t any) string { return timeIn(t, clock.Moment) },
	"mailReason": mailReason,
	"zone":       clock.ZoneName,
	"clockTime":  func(t any) string { return timeIn(t, clock.Clock) },
	// dayOf is the day a moment fell on, in time_zone.
	"dayOf": func(t any) string {
		return timeIn(t, func(t time.Time) string { return t.In(clock.Zone()).Format(time.DateOnly) })
	},
	// kindPath is the UI path of a group or role name: groups or roles.
	"kindPath": func(name string) string {
		if strings.HasPrefix(name, "r_") {
			return "roles"
		}
		return "groups"
	},
	// actionLabel names a delegable action in plain words.
	"actionLabel": func(action string) string {
		if label, ok := application.ActionDescriptions[action]; ok {
			return label
		}
		return action
	},
	// dict passes several values to a shared template.
	"dict": func(pairs ...any) map[string]any {
		out := map[string]any{}
		for index := 0; index+1 < len(pairs); index += 2 {
			out[pairs[index].(string)] = pairs[index+1]
		}
		return out
	},
	"plural": plural,
	// indent sets a domain in a list of choices below the one it is in.
	"indent": func(path string) string {
		if path == "" {
			return ""
		}
		return strings.Repeat("\u00a0\u00a0\u00a0", strings.Count(path, "/")+1)
	},
	// wbr lets a long snake_case name wrap after its underscores.
	"wbr": func(name string) template.HTML {
		return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(name), "_", "_<wbr>"))
	},
	"withQuery": func(path string, pairs ...string) string {
		u, err := url.Parse(path)
		if err != nil {
			return path
		}
		q := u.Query()
		q.Del("page")
		for i := 0; i+1 < len(pairs); i += 2 {
			q.Set(pairs[i], pairs[i+1])
		}
		return u.Path + queryString(q)
	},
	"syncChanges": syncChanges,
	"trimPrefix":  strings.TrimPrefix,
	"join":        strings.Join,
	"span":        span,
	"add":         func(a, b int) int { return a + b },
	"sub":         func(a, b int) int { return a - b },
	"summary":     summaryHTML,
	"displayPath": displayPath,
	"endsTitle":   endsTitle,
	"firstN": func(n int, list []application.Ending) []application.Ending {
		return list[:min(n, len(list))]
	},
	"daysTo":     func(day time.Time) int { return int(day.Sub(application.Today()).Hours() / 24) },
	"limitLabel": application.LimitLabel,
	// durationLabel says how long a request gives: "3 months", "No end".
	"durationLabel": application.DurationLabel,
	// forHow says it after a verb: "for 3 months", "with no end".
	"forHow": func(d string) string {
		if d == "none" {
			return "with no end"
		}
		return "for " + application.LimitLabel(d)
	},
	"timeLimits": func() []string { return application.TimeLimits },
	// limitAdj says a time limit before a noun: "1-month".
	"limitAdj": func(limit string) string {
		return strings.ReplaceAll(strings.TrimSuffix(application.LimitLabel(limit), "s"), " ", "-")
	},
	// lifecycle passes what the shared status section needs.
	"lifecycle": func(base, status string, revision int64, csrf string) map[string]any {
		return map[string]any{"Base": base, "Status": status, "Revision": revision, "CSRF": csrf}
	},
}

func New(app *application.Service, configs ...Config) (http.Handler, error) {
	tpl, err := template.New("").Funcs(templateFuncs).ParseFS(web.Assets, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	config := Config{SecureCookies: true}
	if len(configs) > 0 {
		config = configs[0]
	}
	u := &UI{app: app, tpl: tpl, secureCookies: config.SecureCookies, ldapExplorer: config.LDAPExplorer, ldapAccount: config.LDAPAccount,
		signInMethod: config.SignInMethod, providerName: config.ProviderName, accountURL: strings.TrimRight(config.AccountURL, "/"),
		peopleBaseDN: config.PeopleBaseDN, serviceAccountsBaseDN: config.ServiceAccountsBaseDN, trustedProxies: config.TrustedProxies}
	mux := http.NewServeMux()
	staticFS, err := fs.Sub(web.Assets, "static")
	if err != nil {
		return nil, err
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
	mux.HandleFunc("GET /login", u.loginForm)
	mux.HandleFunc("POST /login", u.login)
	mux.HandleFunc("GET /login/break-glass", u.breakGlassForm)
	mux.HandleFunc("POST /login/break-glass", u.breakGlassLogin)
	mux.HandleFunc("GET /login/oidc", u.oidcLogin)
	mux.HandleFunc("GET /login/oidc/callback", u.oidcCallback)
	mux.HandleFunc("POST /logout", u.logout)
	mux.HandleFunc("GET /confirm", u.confirmForm)
	mux.HandleFunc("POST /confirm", u.confirm)
	mux.HandleFunc("GET /confirm/oidc", u.confirmOIDC)
	mux.HandleFunc("POST /theme", u.setTheme)
	mux.HandleFunc("GET /", u.home)
	mux.HandleFunc("GET /users", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/people", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /people", u.people)
	mux.HandleFunc("GET /service-accounts", u.serviceAccounts)
	mux.HandleFunc("GET /users/new", u.require(application.ActionManageUsers, u.userNew))
	mux.HandleFunc("POST /users/new", u.userCreate)
	mux.HandleFunc("GET /users/{id}", u.named("user", u.userOverview))
	mux.HandleFunc("GET /users/{id}/access", u.named("user", u.userAccess))
	mux.HandleFunc("POST /users/{id}/access/add", u.named("user", u.userAccessAdd))
	mux.HandleFunc("GET /users/{id}/password", u.named("user", u.userPassword))
	mux.HandleFunc("GET /users/{id}/history", u.named("user", u.userHistoryTab))
	mux.HandleFunc("GET /users/{id}/settings", u.named("user", u.userSettings))
	mux.HandleFunc("GET /users/{id}/effective-roles", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/users/"+url.PathEscape(r.PathValue("id"))+"/access", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /users/{id}/effective-groups", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/users/"+url.PathEscape(r.PathValue("id"))+"/access?view=every", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET /users/{id}/edit", u.named("user", u.userEdit))
	mux.HandleFunc("POST /users/{id}/edit", u.named("user", u.userUpdate))
	mux.HandleFunc("GET /users/{id}/status", u.named("user", u.userStatusConfirm))
	mux.HandleFunc("POST /users/{id}/status", u.named("user", u.userStatus))
	mux.HandleFunc("POST /users/{id}/group-memberships/add", u.named("user", u.userGroupAdd))
	mux.HandleFunc("POST /users/{id}/group-memberships/{target}/remove", u.named("user", u.userGroupRemove))
	mux.HandleFunc("POST /users/{id}/role-assignments/add", u.named("user", u.userRoleAdd))
	mux.HandleFunc("POST /users/{id}/role-assignments/{target}/remove", u.named("user", u.userRoleRemove))
	mux.HandleFunc("GET /users/{id}/tokens/new", u.named("user", u.apiTokenNew))
	mux.HandleFunc("POST /users/{id}/tokens/new", u.named("user", u.apiTokenCreate))
	mux.HandleFunc("POST /users/{id}/tokens/{token}/comment", u.named("user", u.apiTokenComment))
	mux.HandleFunc("POST /users/{id}/tokens/{token}/revoke", u.named("user", u.apiTokenRevoke))
	mux.HandleFunc("POST /users/{id}/password/show", u.named("user", u.servicePasswordShow))
	mux.HandleFunc("GET /users/{id}/password/change", u.named("user", u.servicePasswordChangeConfirm))
	mux.HandleFunc("POST /users/{id}/password/change", u.named("user", u.servicePasswordChange))
	mux.HandleFunc("POST /users/{id}/password-reset", u.named("user", u.passwordReset))
	mux.HandleFunc("POST /users/{id}/reset-link", u.named("user", u.resetLink))
	mux.HandleFunc("POST /users/{id}/email-verification", u.named("user", u.emailVerification))
	mux.HandleFunc("POST /users/{id}/sign-in/unlock", u.named("user", u.signInUnlock))
	mux.HandleFunc("POST /users/{id}/sessions/end", u.named("user", u.sessionsEnd))
	mux.HandleFunc("POST /users/{id}/sign-in/allow-link", u.named("user", u.signInAllowLink))
	mux.HandleFunc("POST /users/{id}/sign-in/withdraw-link", u.named("user", u.signInWithdrawLink))
	mux.HandleFunc("POST /users/{id}/sign-in/unlink", u.named("user", u.signInUnlink))

	mux.HandleFunc("GET /domains", u.domains)
	mux.HandleFunc("GET /domain/{path...}", u.domainAt)
	mux.HandleFunc("GET /domains/new", u.require(application.ActionManageDomains, u.domainNew))
	mux.HandleFunc("POST /domains/new", u.domainCreate)
	mux.HandleFunc("GET /domains/{id}", u.domainPageTab)
	mux.HandleFunc("GET /domains/{id}/edit", u.domainEdit)
	mux.HandleFunc("POST /domains/{id}/edit", u.domainSave)
	mux.HandleFunc("GET /domains/{id}/{tab}", u.domainPageTab)
	mux.HandleFunc("POST /domains/{id}/owners/add", u.domainOwnerAdd)
	mux.HandleFunc("POST /domains/{id}/owners/{username}/remove", u.domainOwnerRemove)
	mux.HandleFunc("GET /domains/{id}/status", u.domainStatusConfirm)
	mux.HandleFunc("POST /domains/{id}/status", u.domainStatus)
	mux.HandleFunc("GET /domains/{id}/delegations/new", u.delegationNew)
	mux.HandleFunc("POST /domains/{id}/delegations/new", u.delegationCreate)
	mux.HandleFunc("POST /delegations/{id}/end", u.delegationEnd)

	mux.HandleFunc("GET /groups", u.groups)
	mux.HandleFunc("GET /groups/new", u.require(application.ActionManageCatalog, u.groupNew))
	mux.HandleFunc("POST /groups/new", u.groupCreate)
	mux.HandleFunc("GET /groups/{id}", u.named("group", u.groupOverview))
	mux.HandleFunc("GET /groups/{id}/members", u.named("group", u.groupMembers))
	mux.HandleFunc("GET /groups/{id}/access", u.named("group", u.groupAccess))
	mux.HandleFunc("GET /groups/{id}/history", u.named("group", u.groupHistoryTab))
	mux.HandleFunc("GET /groups/{id}/settings", u.named("group", u.groupSettings))
	mux.HandleFunc("GET /groups/{id}/edit", u.named("group", u.groupEdit))
	mux.HandleFunc("POST /groups/{id}/edit", u.named("group", u.groupUpdate))
	mux.HandleFunc("GET /groups/{id}/status", u.named("group", u.groupStatusConfirm))
	mux.HandleFunc("POST /groups/{id}/status", u.named("group", u.groupStatus))
	mux.HandleFunc("POST /groups/{id}/memberships/add", u.named("group", u.groupUserAdd))
	mux.HandleFunc("POST /groups/{id}/memberships/{target}/remove", u.named("group", u.groupUserRemove))
	mux.HandleFunc("GET /groups/{id}/members/{username}/end", u.named("group", u.groupEndPage))
	mux.HandleFunc("POST /groups/{id}/members/{username}/end", u.named("group", u.groupEndSave))
	mux.HandleFunc("POST /groups/{id}/granted-groups/add", u.named("group", u.groupGrantAdd))
	mux.HandleFunc("POST /groups/{id}/granted-groups/{target}/remove", u.named("group", u.groupGrantRemove))

	mux.HandleFunc("GET /roles", u.roles)
	mux.HandleFunc("GET /roles/new", u.require(application.ActionManageCatalog, u.roleNew))
	mux.HandleFunc("POST /roles/new", u.roleCreate)
	mux.HandleFunc("GET /roles/{id}", u.named("role", u.roleOverview))
	mux.HandleFunc("GET /roles/{id}/members", u.named("role", u.roleMembers))
	mux.HandleFunc("GET /roles/{id}/access", u.named("role", u.roleAccess))
	mux.HandleFunc("GET /roles/{id}/history", u.named("role", u.roleHistoryTab))
	mux.HandleFunc("GET /roles/{id}/settings", u.named("role", u.roleSettings))
	mux.HandleFunc("GET /roles/{id}/edit", u.named("role", u.roleEdit))
	mux.HandleFunc("POST /roles/{id}/edit", u.named("role", u.roleUpdate))
	mux.HandleFunc("GET /roles/{id}/status", u.named("role", u.roleStatusConfirm))
	mux.HandleFunc("POST /roles/{id}/status", u.named("role", u.roleStatus))
	mux.HandleFunc("POST /roles/{id}/assignments/add", u.named("role", u.roleUserAdd))
	mux.HandleFunc("POST /roles/{id}/assignments/{target}/remove", u.named("role", u.roleUserRemove))
	mux.HandleFunc("GET /roles/{id}/members/{username}/end", u.named("role", u.roleEndPage))
	mux.HandleFunc("POST /roles/{id}/members/{username}/end", u.named("role", u.roleEndSave))
	mux.HandleFunc("POST /roles/{id}/granted-groups/add", u.named("role", u.roleGroupGrantAdd))
	mux.HandleFunc("POST /roles/{id}/granted-groups/{target}/remove", u.named("role", u.roleGroupGrantRemove))

	mux.HandleFunc("GET /services", u.services)
	mux.HandleFunc("GET /services/new", u.require(application.ActionManageCatalog, u.serviceNew))
	mux.HandleFunc("POST /services/new", u.serviceCreate)
	mux.HandleFunc("GET /services/{id}", u.named("service", u.serviceOverview))
	mux.HandleFunc("GET /services/{id}/roles", u.named("service", u.serviceRoles))
	mux.HandleFunc("GET /services/{id}/history", u.named("service", u.serviceHistory))
	mux.HandleFunc("GET /services/{id}/settings", u.named("service", u.serviceSettings))
	mux.HandleFunc("GET /services/{id}/edit", u.named("service", u.serviceEdit))
	mux.HandleFunc("POST /services/{id}/edit", u.named("service", u.serviceUpdate))
	mux.HandleFunc("POST /services/{id}/status", u.named("service", u.serviceStatus))
	mux.HandleFunc("POST /services/{id}/roles/add", u.named("service", u.serviceRoleAdd))
	mux.HandleFunc("POST /services/{id}/roles/{role}/remove", u.named("service", u.serviceRoleRemove))
	mux.HandleFunc("POST /services/{id}/audience/add", u.named("service", u.serviceAudienceAdd))
	mux.HandleFunc("POST /services/{id}/audience/{group}/remove", u.named("service", u.serviceAudienceRemove))

	mux.HandleFunc("GET /search", u.search)
	mux.HandleFunc("GET /suggest", u.suggest)
	mux.HandleFunc("GET /requests", u.accessRequests)
	mux.HandleFunc("GET /activity", u.require(application.ActionAdministerSystem, u.activity))
	mux.HandleFunc("GET /requests/new", u.accessRequestNew)
	mux.HandleFunc("POST /requests/new", u.accessRequestCreate)
	mux.HandleFunc("GET /requests/{id}", u.accessRequestOverview)
	mux.HandleFunc("GET /requests/{id}/history", u.accessRequestHistory)
	mux.HandleFunc("POST /requests/{id}/decision", u.accessRequestDecision)
	mux.HandleFunc("POST /requests/{id}/cancel", u.accessRequestCancel)
	mux.HandleFunc("GET /approvals", u.approvals)
	mux.HandleFunc("GET /settings/password-rules", u.require(application.ActionAdministerSystem, u.passwordRules))
	mux.HandleFunc("POST /settings/password-rules", u.passwordRulesSave)
	mux.HandleFunc("GET /operations/ldap", u.require(application.ActionAdministerSystem, u.ldapReconcilerStatus))
	mux.HandleFunc("POST /operations/ldap/start", u.require(application.ActionAdministerSystem, u.ldapSyncStart))
	mux.HandleFunc("POST /operations/ldap/now", u.require(application.ActionAdministerSystem, u.ldapSyncNow))
	mux.HandleFunc("GET /operations/ldap/explorer", u.require(application.ActionAdministerSystem, u.ldapExplorerPage))
	return securityHeaders(u.authenticate(mux)), nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Native form POSTs retain their Origin; cross-origin navigation sends
		// no referrer. no-referrer would turn a browser form's Origin into null.
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (u *UI) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	token, err := u.csrfToken(w, r)
	if err != nil {
		http.Error(w, "could not create request token", http.StatusInternalServerError)
		return
	}
	p.CSRF = token
	p.Theme, p.Path, p.AccountURL = u.theme(r), r.URL.RequestURI(), u.accountURL
	if p.Nav == "" {
		p.Nav = navFor(r.URL.Path)
	}
	if identity, ok := uiIdentity(r.Context()); ok && !p.SignedOut {
		actor := identity.Principal
		p.Actor = &actor
		p.IsAdmin = identity.IsAdmin
		p.Anywhere = identity.Anywhere
		if u.app != nil {
			// The counts are a courtesy: a page still shows without them.
			if frame, err := u.app.Frame(r.Context(), actor.UserID, identity.IsAdmin); err == nil {
				p.Frame = frame
			}
		}
		if p.Notice == "" {
			p.Notice = u.takeFlash(w, r)
		}
	}
	if p.Can == nil {
		p.Can = map[string]bool{}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := u.tpl.ExecuteTemplate(w, name, p); err != nil {
		fmt.Printf("render %s: %v\n", name, err)
	}
}

func (u *UI) csrfToken(w http.ResponseWriter, r *http.Request) (string, error) {
	if session, err := r.Cookie(u.sessionCookieName()); err == nil && session.Value != "" {
		digest := sha256.Sum256([]byte("grant-csrf:" + session.Value))
		return base64.RawURLEncoding.EncodeToString(digest[:]), nil
	}
	if cookie, err := r.Cookie(u.csrfCookieName()); err == nil && cookie.Value != "" {
		return cookie.Value, nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	value := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: u.csrfCookieName(), Value: value, Path: "/", HttpOnly: true, Secure: u.secureCookies, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
	return value, nil
}

func (u *UI) parseMutation(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		return errors.New("invalid form submission")
	}
	var expected string
	if session, err := r.Cookie(u.sessionCookieName()); err == nil && session.Value != "" {
		digest := sha256.Sum256([]byte("grant-csrf:" + session.Value))
		expected = base64.RawURLEncoding.EncodeToString(digest[:])
	} else {
		cookie, err := r.Cookie(u.csrfCookieName())
		if err != nil {
			return errors.New("missing CSRF cookie")
		}
		expected = cookie.Value
	}
	submitted := r.PostForm.Get("csrf_token")
	if len(expected) != len(submitted) || subtle.ConstantTimeCompare([]byte(expected), []byte(submitted)) != 1 {
		return errors.New("invalid CSRF token")
	}
	return nil
}

func (u *UI) mutationOK(w http.ResponseWriter, r *http.Request) bool {
	if err := u.parseMutation(w, r); err != nil {
		u.render(w, r, http.StatusForbidden, "error", page{Title: "Request rejected", Error: err.Error(), Data: errorData{Heading: "Request rejected", Message: "Reload the page and try again.", BackURL: "/"}})
		return false
	}
	return true
}
func revision(r *http.Request) (int64, error) {
	v, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || v < 1 {
		return 0, &application.AppError{Kind: application.KindValidation, Field: "revision", Message: "revision must be a positive number"}
	}
	return v, nil
}

func (u *UI) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		u.notFound(w, r)
		return
	}
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	ctx := r.Context()
	var data homeData
	var err error
	data.Waiting, data.Counts, err = u.app.ListRequests(ctx, identity.Principal.UserID, application.RequestFilter{View: "waiting", Limit: homeWaiting})
	if err == nil {
		data.Totals, err = u.app.Totals(ctx)
	}
	if err == nil {
		data.Ending, err = u.app.EndingSoon(ctx, application.Today().AddDate(0, 0, 30))
	}
	if err == nil && identity.IsAdmin {
		var sync application.LDAPReconcilerStatus
		sync, err = u.app.LDAPReconcilerStatus(ctx)
		data.Sync = &sync
		if len(sync.Runs) > 0 {
			data.LastRun = &sync.Runs[0]
		}
	}
	if err == nil && identity.IsAdmin {
		var recent []application.HistoryEvent
		recent, err = u.app.RecentChanges(ctx, homeRecent)
		data.Recent = historyEventViews(recent)
	}
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	u.render(w, r, http.StatusOK, "home", page{Title: "Home", Data: data})
}

// homeData is Home: the first requests waiting for the viewer, how many of
// each kind Grant holds, and the directory sync and recent changes for root owners.
type homeData struct {
	Waiting []application.RequestRow
	Counts  application.RequestCounts
	Totals  application.Totals
	Sync    *application.LDAPReconcilerStatus
	LastRun *application.LDAPReconciliationRun
	Recent  []historyEventView
	// Ending are the groups and roles the viewer manages where access ends
	// within 30 days, soonest first.
	Ending []application.Ending
}

const homeWaiting, homeRecent = 10, 12

// syncChanges says in words what a sync run changed in the directory.
func syncChanges(c application.LDAPReconciliationCounts) string {
	list := func(verb string, parts ...string) string {
		var kept []string
		for _, p := range parts {
			if !strings.HasPrefix(p, "0 ") {
				kept = append(kept, p)
			}
		}
		switch len(kept) {
		case 0:
			return ""
		case 1:
			return kept[0] + " " + verb
		}
		return strings.Join(kept[:len(kept)-1], ", ") + " and " + kept[len(kept)-1] + " " + verb
	}
	var out []string
	for _, clause := range []string{
		list("added", plural(c.UsersCreated, "user", "users"), plural(c.GroupsCreated, "group", "groups"), plural(c.MembershipsAdded, "membership", "memberships")),
		list("changed", plural(c.UsersUpdated, "user", "users"), plural(c.GroupsUpdated, "group", "groups")),
		list("removed", plural(c.UsersDeleted, "user", "users"), plural(c.GroupsDeleted, "group", "groups"), plural(c.MembershipsRemoved, "membership", "memberships")),
		list("written", plural(c.PasswordsWritten, "service password", "service passwords")),
	} {
		if clause != "" {
			out = append(out, clause)
		}
	}
	return strings.Join(out, "; ")
}

// span is a duration without its zero parts: 10s, 5m, 1h30m.
func span(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// ldapSyncData is the sync page. Found is how many entries a never-synced
// Grant found, and More how many of them the list leaves out. Problems marks
// a run list with errors in it.
type ldapSyncData struct {
	application.LDAPReconcilerStatus
	Found, More                     int
	PeopleBase, ServiceAccountsBase string
	Problems                        bool
	// People are the found entries that are people in Grant, who lose
	// their directory password when the entries are deleted.
	People map[string]bool
	// Undoes says what syncing from a database older than the directory
	// changes there.
	Undoes string
}

func (u *UI) ldapReconcilerStatus(w http.ResponseWriter, r *http.Request) {
	u.renderLDAPSync(w, r, http.StatusOK, "")
}

func (u *UI) renderLDAPSync(w http.ResponseWriter, r *http.Request, code int, failure string) {
	status, err := u.app.LDAPReconcilerStatus(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data := ldapSyncData{LDAPReconcilerStatus: status, Found: status.FoundUsers + status.FoundGroups,
		PeopleBase: u.peopleBaseDN, ServiceAccountsBase: u.serviceAccountsBaseDN}
	if data.ServiceAccountsBase == data.PeopleBase {
		data.ServiceAccountsBase = ""
	}
	data.More = data.Found - len(status.FoundEntries)
	data.People = map[string]bool{}
	for _, dn := range status.FoundPeopleEntries {
		data.People[dn] = true
	}
	for _, run := range status.Runs {
		data.Problems = data.Problems || run.ErrorSummary != "" || run.Counts.ErrorCount > 0
	}
	if status.Behind {
		data.Undoes = behindChanges(status.FoundUsers, status.FoundGroups, status.FoundChanges)
	}
	u.render(w, r, code, "ldap_reconciler", page{Title: "Directory sync", Error: failure, Data: data, Nav: "sync"})
}

// ldapSyncStart records a root owner's agreement that a never-synced Grant
// deletes the entries it found. The form carries how many entries the page
// listed and in which directory, so agreeing to a list that has since grown,
// or that is now another directory's, is refused.
func (u *UI) ldapSyncStart(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	entries, err := strconv.Atoi(r.PostForm.Get("entries"))
	if err != nil {
		err = &application.AppError{Kind: application.KindValidation, Field: "entries", Message: "reload the page and try again"}
	} else {
		err = u.app.ConfirmLDAPSyncStart(r.Context(), entries, r.PostForm.Get("directory"))
	}
	if u.confirmFirst(w, r, err, "/operations/ldap") {
		return
	}
	if application.IsKind(err, application.KindForbidden) {
		u.forbidden(w, r)
		return
	}
	if err != nil {
		u.renderLDAPSync(w, r, statusFor(err), errorMessage(err))
		return
	}
	if status, err := u.app.LDAPReconcilerStatus(r.Context()); err == nil && status.Behind {
		u.done(w, r, "/operations/ldap", "Grant syncs from this database at its next run.")
		return
	}
	u.done(w, r, "/operations/ldap", "Grant deletes the entries it found and starts syncing at its next run.")
}

// behindChanges says what syncing from a database older than the directory
// does there.
func behindChanges(users, groups, others int) string {
	var parts []string
	if users > 0 {
		parts = append(parts, plural(users, "user entry", "user entries"))
	}
	if groups > 0 {
		parts = append(parts, plural(groups, "group entry", "group entries"))
	}
	deletes := ""
	if len(parts) > 0 {
		deletes = "deletes " + strings.Join(parts, " and ")
	}
	switch {
	case deletes != "" && others > 0:
		return "Syncing from it " + deletes + ", and makes " + plural(others, "other change", "other changes") + "."
	case deletes != "":
		return "Syncing from it " + deletes + "."
	case others > 0:
		return "Syncing from it makes " + plural(others, "change", "changes") + "."
	}
	return "Syncing from it changes nothing there now."
}

// ldapSyncNow starts a run without waiting for the interval.
func (u *UI) ldapSyncNow(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	err := u.app.SyncLDAPNow(r.Context())
	if application.IsKind(err, application.KindForbidden) {
		u.forbidden(w, r)
		return
	}
	if err != nil {
		u.renderLDAPSync(w, r, statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/operations/ldap", "A run starts now, or when the one going finishes. Reload in a moment to see it.")
}

// permissions returns what the signed-in user may do with an object. It only
// decides which controls appear; commands check again.
func (u *UI) permissions(r *http.Request, kind, id string) map[string]bool {
	identity, ok := uiIdentity(r.Context())
	if !ok || u.app == nil {
		return map[string]bool{}
	}
	scope, err := u.app.ScopeOf(r.Context(), kind, id)
	if err != nil {
		return map[string]bool{}
	}
	can, err := u.app.Permissions(r.Context(), identity.Principal.UserID, scope)
	if err != nil {
		return map[string]bool{}
	}
	return can
}

func (u *UI) userNew(w http.ResponseWriter, r *http.Request) {
	// Someone creating a person here means it, so the welcome email starts
	// ticked. The API sends one only when asked.
	kind := r.URL.Query().Get("kind")
	if kind != application.UserKindService {
		kind = application.UserKindPerson
	}
	u.renderCatalogForm(w, r, 200, formData{Kind: "user", Domain: r.URL.Query().Get("domain"), UserKind: kind, CancelURL: accountsURL(kind), SendPasswordLink: true}, "")
}
func (u *UI) groupNew(w http.ResponseWriter, r *http.Request) {
	u.renderCatalogForm(w, r, 200, formData{Kind: "group", Domain: r.URL.Query().Get("domain"), CancelURL: "/groups",
		Requestable: true, DirectAdd: true, ApprovalsRequired: 1}, "")
}
func (u *UI) roleNew(w http.ResponseWriter, r *http.Request) {
	u.renderCatalogForm(w, r, 200, formData{Kind: "role", Domain: r.URL.Query().Get("domain"), CancelURL: "/roles",
		Requestable: true, DirectAdd: true, ApprovalsRequired: 1}, "")
}

// accountsURL is the list a kind of account is in.
func accountsURL(kind string) string {
	if kind == application.UserKindService {
		return "/service-accounts"
	}
	return "/people"
}

// prefixed puts a group's or role's prefix on a name typed without it.
func prefixed(prefix, name string) string {
	name = strings.TrimSpace(name)
	if strings.HasPrefix(name, prefix) {
		return name
	}
	return prefix + name
}

// newRequestSettings reads a create form's request settings.
func newRequestSettings(r *http.Request, data *formData) (*application.RequestSettings, error) {
	data.Requestable, data.DirectAdd = r.PostForm.Get("requestable") == "true", r.PostForm.Get("direct_add") == "true"
	n, err := 1, error(nil)
	if given := strings.TrimSpace(r.PostForm.Get("approvals_required")); given != "" {
		n, err = strconv.Atoi(given)
	}
	data.ApprovalsRequired = n
	data.TimeLimit = r.PostForm.Get("time_limit")
	if err != nil {
		return nil, &application.AppError{Kind: application.KindValidation, Field: "approvals_required", Message: "approvals must be a number from 1 to 5"}
	}
	return &application.RequestSettings{Requestable: data.Requestable, DirectAdd: data.DirectAdd, ApprovalsRequired: n, TimeLimit: data.TimeLimit}, nil
}

// renderCatalogForm shows a create or edit form with the domains to choose.
func (u *UI) renderCatalogForm(w http.ResponseWriter, r *http.Request, status int, data formData, message string) {
	if u.app != nil { // protocol-only unit tests have no database
		domains, err := u.app.ListDomains(r.Context())
		if err != nil {
			u.appError(w, r, err, data.CancelURL)
			return
		}
		for _, domain := range domains {
			if domain.Status == "active" {
				data.Domains = append(data.Domains, domain)
			}
		}
		data.PasswordLinks = data.Kind == "user" && !data.Edit && u.app.PasswordResetAvailable()
		kind, defaults := application.UserKindPerson, u.app.POSIXDefaults()
		if data.UserKind == application.UserKindService {
			kind = application.UserKindService
		}
		data.DefaultHome, data.DefaultShell = defaults.Home(kind, "alice"), defaults.LoginShell(kind)
	}
	verb := "Create "
	if data.Edit {
		verb = "Edit "
	}
	u.render(w, r, status, "resource_form", page{Title: verb + data.Kind, Error: message, Data: data})
}

func (u *UI) userCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := formData{Kind: "user", Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"), Email: r.PostForm.Get("email"),
		UserKind: r.PostForm.Get("kind"), Surname: r.PostForm.Get("surname"), HomeDirectory: r.PostForm.Get("home_directory"), LoginShell: r.PostForm.Get("login_shell"),
		CancelURL: accountsURL(r.PostForm.Get("kind")), SendPasswordLink: r.PostForm.Get("send_password_link") == "true"}
	domain := ""
	if data.UserKind == application.UserKindService {
		domain = data.Domain // the form hides the domain for a person
		// Hidden person-only fields never belong to a service account.
		data.Email, data.SendPasswordLink = "", false
	}
	v, err := u.app.CreateUser(r.Context(), application.CreateUser{Username: data.Name, Domain: domain, DisplayName: data.DisplayName, Email: data.Email,
		Kind: data.UserKind, Surname: data.Surname, HomeDirectory: data.HomeDirectory, LoginShell: data.LoginShell, SendPasswordLink: data.SendPasswordLink})
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	message := "Added " + v.Username + "."
	if data.SendPasswordLink {
		message = "Added " + v.Username + ". Grant emails a link to choose a password."
	} else if v.Kind == application.UserKindService {
		// What a new service account needs next is its password or a token.
		u.done(w, r, "/users/"+v.Username+"/password", "Created "+v.Username+".")
		return
	}
	u.done(w, r, "/users/"+v.Username, message)
}
func (u *UI) groupCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := formData{Kind: "group", Name: prefixed("g_", r.PostForm.Get("name")), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"),
		Description: r.PostForm.Get("description"), GIDNumber: strings.TrimSpace(r.PostForm.Get("gid_number")), CancelURL: "/groups"}
	settings, err := newRequestSettings(r, &data)
	gid := 0
	if err == nil && data.GIDNumber != "" {
		if gid, err = strconv.Atoi(data.GIDNumber); err != nil {
			err = &application.AppError{Kind: application.KindValidation, Field: "gid_number", Message: "the GID must be a number"}
		}
	}
	var v groups.Group
	if err == nil {
		v, err = u.app.CreateGroup(r.Context(), application.CreateGroup{Name: data.Name, Domain: data.Domain, DisplayName: data.DisplayName, Description: data.Description,
			GIDNumber: gid, Requests: settings})
	}
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/groups/"+v.Name, "Created "+v.Name+".")
}
func (u *UI) roleCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := formData{Kind: "role", Name: prefixed("r_", r.PostForm.Get("name")), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"),
		Description: r.PostForm.Get("description"), CancelURL: "/roles"}
	settings, err := newRequestSettings(r, &data)
	var v roles.Role
	if err == nil {
		v, err = u.app.CreateRole(r.Context(), application.CreateRole{Name: data.Name, Domain: data.Domain, DisplayName: data.DisplayName, Description: data.Description,
			Requests: settings})
	}
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/roles/"+v.Name, "Created "+v.Name+". Give it groups on its Access tab.")
}

func (u *UI) userEdit(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	if !u.permissions(r, "user", v.ID)[application.ActionManageUsers] {
		u.forbidden(w, r)
		return
	}
	if refusal, err := u.app.AccountRefusal(r.Context(), v.ID); err != nil || refusal != "" {
		u.appError(w, r, &application.AppError{Kind: application.KindForbidden, Message: "Only a root owner manages this account: " + refusal + "."}, "/users/"+v.ID)
		return
	}
	fixed, err := u.app.RecoveryRefusal(r.Context(), v.ID)
	if err != nil {
		u.appError(w, r, err, "/users/"+v.ID)
		return
	}
	u.renderCatalogForm(w, r, 200, formData{Kind: "user", Edit: true, Name: v.Username, Domain: v.Domain, UserKind: v.Kind, DisplayName: v.DisplayName, Email: v.Email, Surname: v.Surname,
		HomeDirectory: v.HomeDirectory, LoginShell: v.LoginShell, Revision: v.Revision, CancelURL: "/users/" + v.ID, EmailFixed: fixed}, "")
}
func (u *UI) groupEdit(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	if !u.permissions(r, "group", v.ID)[application.ActionManageCatalog] {
		u.forbidden(w, r)
		return
	}
	longer, err := u.app.LongerGivers(r.Context(), v.ID, v.TimeLimit)
	if err != nil {
		u.appError(w, r, err, "/groups/"+v.Name)
		return
	}
	u.renderCatalogForm(w, r, 200, formData{Kind: "group", Edit: true, Name: v.Name, Domain: v.Domain, DisplayName: v.DisplayName, Description: v.Description,
		Requestable: v.Requestable, ApprovalsRequired: v.ApprovalsRequired, DirectAdd: v.DirectAdd, SelfServicePasswordReset: v.SelfServicePasswordReset,
		TimeLimit: v.TimeLimit, Longer: longer, Revision: v.Revision, CancelURL: "/groups/" + v.ID}, "")
}
func (u *UI) roleEdit(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	if !u.permissions(r, "role", v.ID)[application.ActionManageCatalog] {
		u.forbidden(w, r)
		return
	}
	u.renderCatalogForm(w, r, 200, formData{Kind: "role", Edit: true, Name: v.Name, Domain: v.Domain, DisplayName: v.DisplayName, Description: v.Description,
		Requestable: v.Requestable, ApprovalsRequired: v.ApprovalsRequired, DirectAdd: v.DirectAdd, TimeLimit: v.TimeLimit, Revision: v.Revision, CancelURL: "/roles/" + v.ID}, "")
}

// editForm reads an edit form. Empty account paths keep their values.
func editForm(r *http.Request, kind, id string) (formData, error) {
	rev, err := revision(r)
	data := formData{Kind: kind, Edit: true, Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"),
		Email: r.PostForm.Get("email"), Surname: r.PostForm.Get("surname"), HomeDirectory: r.PostForm.Get("home_directory"),
		LoginShell: r.PostForm.Get("login_shell"), Description: r.PostForm.Get("description"), UserKind: r.PostForm.Get("kind"),
		Requestable: r.PostForm.Get("requestable") == "true", DirectAdd: r.PostForm.Get("direct_add") == "true",
		SelfServicePasswordReset: r.PostForm.Get("self_service_password_reset") == "true", PasswordResetShown: r.PostForm.Get("password_reset_setting") == "shown",
		TimeLimit: r.PostForm.Get("time_limit"), Revision: rev, CancelURL: "/" + kind + "s/" + id}
	if err != nil {
		return data, err
	}
	data.ApprovalsRequired, err = strconv.Atoi(r.PostForm.Get("approvals_required"))
	if kind != "user" && err != nil {
		return data, &application.AppError{Kind: application.KindValidation, Field: "approvals_required", Message: "approvals must be a number from 1 to 5"}
	}
	return data, nil
}

func optionalPath(value string) *string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return &value
}

func (u *UI) userUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data, err := editForm(r, "user", id)
	if err == nil {
		var domain *string // people have none
		if data.UserKind == application.UserKindService {
			domain = &data.Domain
		}
		_, err = u.app.PatchUser(r.Context(), application.UserPatch{ID: id, DisplayName: &data.DisplayName, Email: &data.Email, Surname: &data.Surname,
			HomeDirectory: optionalPath(data.HomeDirectory), LoginShell: optionalPath(data.LoginShell), Domain: domain, ExpectedRevision: data.Revision})
	}
	if err != nil {
		if fixed, refusalErr := u.app.RecoveryRefusal(r.Context(), id); refusalErr == nil {
			data.EmailFixed = fixed
		}
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/users/"+data.Name, "Saved.")
}
func (u *UI) groupUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data, err := editForm(r, "group", id)
	if err == nil && u.askToShorten(w, r, "group", id, data) {
		return
	}
	saved := "Saved."
	if err == nil {
		saved = u.savedSaying(r, "group", id, data)
		// Only root owners get the checkbox. Anyone else's form leaves the
		// setting as it is, instead of turning it off by its absence.
		var reset *bool
		if data.PasswordResetShown {
			reset = &data.SelfServicePasswordReset
		}
		_, err = u.app.PatchGroup(r.Context(), application.GroupPatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description, Domain: &data.Domain,
			Requestable: &data.Requestable, ApprovalsRequired: &data.ApprovalsRequired, DirectAdd: &data.DirectAdd, SelfServicePasswordReset: reset,
			TimeLimit: &data.TimeLimit, ExpectedRevision: data.Revision})
	}
	if err != nil {
		if group, readErr := u.app.GetGroup(r.Context(), id); readErr == nil && !data.PasswordResetShown {
			data.SelfServicePasswordReset = group.SelfServicePasswordReset
		}
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/groups/"+data.Name, saved)
}
func (u *UI) roleUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data, err := editForm(r, "role", id)
	if err == nil && u.askToShorten(w, r, "role", id, data) {
		return
	}
	saved := "Saved."
	if err == nil {
		saved = u.savedSaying(r, "role", id, data)
		_, err = u.app.PatchRole(r.Context(), application.RolePatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description, Domain: &data.Domain,
			Requestable: &data.Requestable, ApprovalsRequired: &data.ApprovalsRequired, DirectAdd: &data.DirectAdd, TimeLimit: &data.TimeLimit,
			ExpectedRevision: data.Revision})
	}
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/roles/"+data.Name, saved)
}

// statusConfirmData is the page shown before disabling or retiring
// something: who loses what.
type statusConfirmData struct {
	Kind, Name, Status, Action, BackURL string
	Revision                            int64
	Impact                              application.Impact
	// Contents is what a domain still holds; RetireContents retires it too.
	Contents *application.DomainContents
}

// loser is one account and everything it would lose.
type loser struct {
	Username string
	Names    []string
}

// Losers are the losses one account to a row, in the order they come.
func (d statusConfirmData) Losers() []loser {
	var out []loser
	at := map[string]int{}
	for _, l := range d.Impact.Losses {
		i, ok := at[l.Username]
		if !ok {
			i = len(out)
			at[l.Username] = i
			out = append(out, loser{Username: l.Username})
		}
		out[i].Names = append(out[i].Names, l.Name)
	}
	return out
}

func (u *UI) userStatusConfirm(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	u.statusConfirm(w, r, "user", v.ID, v.Username, v.Revision)
}
func (u *UI) groupStatusConfirm(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	u.statusConfirm(w, r, "group", v.ID, v.Name, v.Revision)
}
func (u *UI) roleStatusConfirm(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	u.statusConfirm(w, r, "role", v.ID, v.Name, v.Revision)
}

func (u *UI) statusConfirm(w http.ResponseWriter, r *http.Request, kind, id, name string, rev int64) {
	base := "/" + kind + "s/" + id
	status := r.URL.Query().Get("to")
	if status != "disabled" && status != "retired" {
		u.appError(w, r, &application.AppError{Kind: application.KindValidation, Message: "choose disabled or retired"}, base)
		return
	}
	impact, err := u.app.PreviewImpact(r.Context(), kind, name)
	if err != nil {
		u.appError(w, r, err, base)
		return
	}
	verb := map[string]string{"disabled": "Disable ", "retired": "Retire "}[status]
	u.render(w, r, http.StatusOK, "status_confirm", page{Title: verb + name, Data: statusConfirmData{
		Kind: kind, Name: name, Status: status, Action: base + "/status", BackURL: base, Revision: rev, Impact: impact,
	}})
}

func (u *UI) userStatus(w http.ResponseWriter, r *http.Request)  { u.status(w, r, "user") }
func (u *UI) groupStatus(w http.ResponseWriter, r *http.Request) { u.status(w, r, "group") }
func (u *UI) roleStatus(w http.ResponseWriter, r *http.Request)  { u.status(w, r, "role") }
func (u *UI) status(w http.ResponseWriter, r *http.Request, kind string) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	status := r.PostForm.Get("status")
	rev, err := revision(r)
	if err == nil {
		switch kind {
		case "user":
			_, err = u.app.PatchUser(r.Context(), application.UserPatch{ID: id, Status: &status, ExpectedRevision: rev})
		case "group":
			_, err = u.app.PatchGroup(r.Context(), application.GroupPatch{ID: id, Status: &status, ExpectedRevision: rev})
		case "role":
			_, err = u.app.PatchRole(r.Context(), application.RolePatch{ID: id, Status: &status, ExpectedRevision: rev})
		}
	}
	base := "/" + kind + "s/" + id
	if err != nil {
		u.appError(w, r, err, base)
		return
	}
	u.done(w, r, base, map[string]string{"active": "Active again.", "disabled": "Disabled. Enabling it brings everything back.",
		"retired": "Retired. Restoring brings it back empty."}[status])
}

type relFunc func() (application.RelationshipResult, error)

func (u *UI) relationship(w http.ResponseWriter, r *http.Request, back string, fn relFunc) {
	u.relationshipSaying(w, r, back, func() string { return "" }, fn)
}

// relationshipSaying is relationship that leaves message on the page it
// returns to.
func (u *UI) relationshipSaying(w http.ResponseWriter, r *http.Request, back string, message func() string, fn relFunc) {
	if !u.mutationOK(w, r) {
		return
	}
	if _, err := fn(); err != nil {
		u.appError(w, r, err, back)
		return
	}
	u.done(w, r, back, message())
}
func (u *UI) userGroupAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/users/"+id, func() (application.RelationshipResult, error) {
		user, err := u.app.GetUser(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddUserToGroupByName(r.Context(), application.UserGroupNameCommand{Username: user.Username, GroupName: r.PostForm.Get("group_name")})
	})
}
func (u *UI) userGroupRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/users/"+id+"/access", func() string { return "Removed " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		user, err := u.app.GetUser(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveUserFromGroupByName(r.Context(), application.UserGroupNameCommand{Username: user.Username, GroupName: r.PathValue("target")})
	})
}
func (u *UI) userRoleAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/users/"+id, func() (application.RelationshipResult, error) {
		user, err := u.app.GetUser(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AssignRoleToUserByName(r.Context(), application.UserRoleNameCommand{Username: user.Username, RoleName: r.PostForm.Get("role_name")})
	})
}
func (u *UI) userRoleRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/users/"+id+"/access", func() string { return "Removed " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		user, err := u.app.GetUser(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveRoleFromUserByName(r.Context(), application.UserRoleNameCommand{Username: user.Username, RoleName: r.PathValue("target")})
	})
}
func (u *UI) groupUserAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var end *time.Time
	u.relationshipSaying(w, r, "/groups/"+id+"/members", func() string { return addedSaying("Added "+r.PostForm.Get("username"), end) }, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		chosen, err := readHowLong(r)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		end = withinLimit(chosen, group.TimeLimit)
		return u.app.AddUserToGroupByName(r.Context(), application.UserGroupNameCommand{Username: r.PostForm.Get("username"), GroupName: group.Name, EndsOn: end})
	})
}
func (u *UI) groupUserRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/groups/"+id+"/members", func() string { return "Removed " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveUserFromGroupByName(r.Context(), application.UserGroupNameCommand{Username: r.PathValue("target"), GroupName: group.Name})
	})
}
func (u *UI) groupGrantAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/groups/"+id+"/access", func() string { return "It now includes " + r.PostForm.Get("granted_group_name") + "." }, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddGroupGrantByName(r.Context(), application.GroupGrantNameCommand{GroupName: group.Name, GrantedGroupName: r.PostForm.Get("granted_group_name")})
	})
}
func (u *UI) groupGrantRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/groups/"+id+"/access", func() string { return "It no longer includes " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveGroupGrantByName(r.Context(), application.GroupGrantNameCommand{GroupName: group.Name, GrantedGroupName: r.PathValue("target")})
	})
}
func (u *UI) roleUserAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var end *time.Time
	u.relationshipSaying(w, r, "/roles/"+id+"/members", func() string { return addedSaying("Added "+r.PostForm.Get("username"), end) }, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		chosen, err := readHowLong(r)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		end = withinLimit(chosen, role.TimeLimit)
		return u.app.AssignRoleToUserByName(r.Context(), application.UserRoleNameCommand{Username: r.PostForm.Get("username"), RoleName: role.Name, EndsOn: end})
	})
}
func (u *UI) roleUserRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/roles/"+id+"/members", func() string { return "Removed " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveRoleFromUserByName(r.Context(), application.UserRoleNameCommand{Username: r.PathValue("target"), RoleName: role.Name})
	})
}
func (u *UI) roleGroupGrantAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/roles/"+id+"/access", func() string { return "It now gives " + r.PostForm.Get("granted_group_name") + "." }, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddRoleGroupGrantByName(r.Context(), application.RoleGroupNameCommand{RoleName: role.Name, GroupName: r.PostForm.Get("granted_group_name")})
	})
}
func (u *UI) roleGroupGrantRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationshipSaying(w, r, "/roles/"+id+"/access", func() string { return "It no longer gives " + r.PathValue("target") + "." }, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveRoleGroupGrantByName(r.Context(), application.RoleGroupNameCommand{RoleName: role.Name, GroupName: r.PathValue("target")})
	})
}

func statusFor(err error) int {
	switch {
	case application.IsKind(err, application.KindUnauthorized):
		return http.StatusUnauthorized
	case application.IsKind(err, application.KindForbidden):
		return http.StatusForbidden
	case application.IsKind(err, application.KindNotFound):
		return http.StatusNotFound
	case application.IsKind(err, application.KindConflict):
		return http.StatusConflict
	case application.IsKind(err, application.KindPrecondition):
		return http.StatusPreconditionFailed
	case application.IsKind(err, application.KindIdempotencyInProgress):
		return http.StatusConflict
	case application.IsKind(err, application.KindIdempotencyReused):
		return http.StatusUnprocessableEntity
	case application.IsKind(err, application.KindDuplicate), application.IsKind(err, application.KindCycle):
		return http.StatusConflict
	case application.IsKind(err, application.KindImmutable):
		return http.StatusConflict
	case application.IsKind(err, application.KindGoverned):
		return http.StatusConflict
	case application.IsKind(err, application.KindValidation):
		return http.StatusUnprocessableEntity
	case application.IsKind(err, application.KindUnavailable):
		return http.StatusServiceUnavailable
	case application.IsKind(err, application.KindRateLimited):
		return http.StatusTooManyRequests
	default:
		return http.StatusInternalServerError
	}
}

// errorMessage returns the text to show for err. Internal errors are logged
// and replaced by a generic message, as the API does.
func errorMessage(err error) string {
	if statusFor(err) == http.StatusInternalServerError {
		log.Printf("UI error: %v", err)
		return "An internal error prevented the request."
	}
	return err.Error()
}

func (u *UI) appError(w http.ResponseWriter, r *http.Request, err error, back string) {
	if u.confirmFirst(w, r, err, back) {
		return
	}
	status := statusFor(err)
	message := errorMessage(err)
	u.render(w, r, status, "error", page{Title: "Request failed", Error: message, Data: errorData{Heading: http.StatusText(status), Message: message, BackURL: back}})
}
func (u *UI) notFound(w http.ResponseWriter, r *http.Request) {
	u.render(w, r, 404, "error", page{Title: "Not found", Data: errorData{Heading: "Not found", Message: "That page does not exist.", BackURL: "/"}})
}

// timeIn formats a time.Time or a *time.Time; nil is empty.
func timeIn(value any, format func(time.Time) string) string {
	switch t := value.(type) {
	case time.Time:
		return format(t)
	case *time.Time:
		if t != nil {
			return format(*t)
		}
	}
	return ""
}
