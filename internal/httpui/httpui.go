package httpui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"grant/internal/application"
	"grant/internal/ldapreconcile"
	"grant/web"
)

type UI struct {
	app           *application.Service
	tpl           *template.Template
	secureCookies bool
	ldapExplorer  func(context.Context) (ldapreconcile.ExplorerSnapshot, error)
	signInMethod  string
	providerName  string
}

type page struct {
	Title       string
	CSRF        string
	Error       string
	Data        any
	Actor       *application.Principal
	SignedOut   bool
	SelfService bool
	// IsAdmin marks a root owner: LDAP operations and the whole audit log.
	IsAdmin bool
	// Can holds the actions allowed on the page's object; Anywhere those
	// allowed somewhere. They only decide which controls appear.
	Can, Anywhere map[string]bool
}

type listData struct {
	Kind, KindPlural, Path string
	Rows                   []listRow
}
type listRow struct {
	ID, Name, DisplayName, Domain, Status string
	Builtin                               bool
}

// formData fills the create and edit forms of users, groups, and roles.
type formData struct {
	Kind, Name, Domain, DisplayName, Email, Description, CancelURL string
	// Directory account fields of a user.
	UserKind, Surname, HomeDirectory, LoginShell string
	// SendPasswordLink is the creator's choice to email a new person a
	// set-password link. PasswordLinks says whether Grant can send one.
	SendPasswordLink, PasswordLinks bool
	// Request settings of a group or role.
	Requestable, DirectAdd bool
	ApprovalsRequired      int
	// SelfServicePasswordReset is a group's; only root owners see it as a
	// checkbox. PasswordResetShown says the submitted form had it.
	SelfServicePasswordReset, PasswordResetShown bool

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
	// Tokens is set when the viewer may manage this user's API tokens.
	Tokens *apiTokenData
	// PasswordReset and EmailVerification say whether administrators can
	// email people a set-password or a verification link; ResetLink whether
	// they can make one to hand over.
	PasswordReset, EmailVerification, ResetLink bool
}
type groupDetailData struct {
	application.GroupDetail
	History historyData
}
type roleDetailData struct {
	application.RoleDetail
	History historyData
}

type effectiveAccessData struct {
	UserID, Username, DisplayName, Status string
	Kind, KindPlural, TargetPath          string
	Values                                []application.AccessPath
	NextURL                               string
}

type Config struct {
	// SecureCookies is false when management_ui.public_url is http://.
	SecureCookies bool
	// LDAPExplorer is nil when LDAP is disabled. Each call must use its own
	// short-lived directory connection because handlers may run concurrently.
	LDAPExplorer func(context.Context) (ldapreconcile.ExplorerSnapshot, error)
	// SignInMethod is empty for administrator-only recovery mode, or ldap/oidc.
	SignInMethod string
	ProviderName string
}

var templateFuncs = template.FuncMap{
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
	"displayPath": func(path string) string {
		if path == "" {
			return "/ (root)"
		}
		return path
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
	u := &UI{app: app, tpl: tpl, secureCookies: config.SecureCookies, ldapExplorer: config.LDAPExplorer,
		signInMethod: config.SignInMethod, providerName: config.ProviderName}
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
	mux.HandleFunc("GET /", u.home)
	mux.HandleFunc("GET /users", u.users)
	mux.HandleFunc("GET /users/new", u.require(application.ActionManageUsers, u.userNew))
	mux.HandleFunc("POST /users/new", u.userCreate)
	mux.HandleFunc("GET /users/{id}", u.userDetail)
	mux.HandleFunc("GET /users/{id}/history", u.userHistory)
	mux.HandleFunc("GET /users/{id}/effective-roles", u.userEffectiveRoles)
	mux.HandleFunc("GET /users/{id}/effective-groups", u.userEffectiveGroups)
	mux.HandleFunc("GET /users/{id}/edit", u.userEdit)
	mux.HandleFunc("POST /users/{id}/edit", u.userUpdate)
	mux.HandleFunc("GET /users/{id}/status", u.userStatusConfirm)
	mux.HandleFunc("POST /users/{id}/status", u.userStatus)
	mux.HandleFunc("POST /users/{id}/group-memberships/add", u.userGroupAdd)
	mux.HandleFunc("POST /users/{id}/group-memberships/{target}/remove", u.userGroupRemove)
	mux.HandleFunc("POST /users/{id}/role-assignments/add", u.userRoleAdd)
	mux.HandleFunc("POST /users/{id}/role-assignments/{target}/remove", u.userRoleRemove)
	mux.HandleFunc("GET /users/{id}/tokens/new", u.apiTokenNew)
	mux.HandleFunc("POST /users/{id}/tokens/new", u.apiTokenCreate)
	mux.HandleFunc("POST /users/{id}/tokens/{token}/comment", u.apiTokenComment)
	mux.HandleFunc("POST /users/{id}/tokens/{token}/revoke", u.apiTokenRevoke)
	mux.HandleFunc("POST /users/{id}/password/show", u.servicePasswordShow)
	mux.HandleFunc("GET /users/{id}/password/change", u.servicePasswordChangeConfirm)
	mux.HandleFunc("POST /users/{id}/password/change", u.servicePasswordChange)
	mux.HandleFunc("POST /users/{id}/password-reset", u.passwordReset)
	mux.HandleFunc("POST /users/{id}/reset-link", u.resetLink)
	mux.HandleFunc("POST /users/{id}/email-verification", u.emailVerification)

	mux.HandleFunc("GET /domains", u.domains)
	mux.HandleFunc("GET /domains/new", u.require(application.ActionManageDomains, u.domainNew))
	mux.HandleFunc("POST /domains/new", u.domainCreate)
	mux.HandleFunc("GET /domains/{id}", u.domainDetail)
	mux.HandleFunc("GET /domains/{id}/history", u.domainHistory)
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
	mux.HandleFunc("GET /groups/{id}", u.groupDetail)
	mux.HandleFunc("GET /groups/{id}/history", u.groupHistory)
	mux.HandleFunc("GET /groups/{id}/edit", u.groupEdit)
	mux.HandleFunc("POST /groups/{id}/edit", u.groupUpdate)
	mux.HandleFunc("GET /groups/{id}/status", u.groupStatusConfirm)
	mux.HandleFunc("POST /groups/{id}/status", u.groupStatus)
	mux.HandleFunc("POST /groups/{id}/memberships/add", u.groupUserAdd)
	mux.HandleFunc("POST /groups/{id}/memberships/{target}/remove", u.groupUserRemove)
	mux.HandleFunc("POST /groups/{id}/granted-groups/add", u.groupGrantAdd)
	mux.HandleFunc("POST /groups/{id}/granted-groups/{target}/remove", u.groupGrantRemove)

	mux.HandleFunc("GET /roles", u.roles)
	mux.HandleFunc("GET /roles/new", u.require(application.ActionManageCatalog, u.roleNew))
	mux.HandleFunc("POST /roles/new", u.roleCreate)
	mux.HandleFunc("GET /roles/{id}", u.roleDetail)
	mux.HandleFunc("GET /roles/{id}/history", u.roleHistory)
	mux.HandleFunc("GET /roles/{id}/edit", u.roleEdit)
	mux.HandleFunc("POST /roles/{id}/edit", u.roleUpdate)
	mux.HandleFunc("GET /roles/{id}/status", u.roleStatusConfirm)
	mux.HandleFunc("POST /roles/{id}/status", u.roleStatus)
	mux.HandleFunc("POST /roles/{id}/assignments/add", u.roleUserAdd)
	mux.HandleFunc("POST /roles/{id}/assignments/{target}/remove", u.roleUserRemove)
	mux.HandleFunc("POST /roles/{id}/granted-groups/add", u.roleGroupGrantAdd)
	mux.HandleFunc("POST /roles/{id}/granted-groups/{target}/remove", u.roleGroupGrantRemove)

	mux.HandleFunc("GET /services", u.services)
	mux.HandleFunc("GET /services/new", u.require(application.ActionManageCatalog, u.serviceNew))
	mux.HandleFunc("POST /services/new", u.serviceCreate)
	mux.HandleFunc("GET /services/{id}", u.serviceDetail)
	mux.HandleFunc("GET /services/{id}/history", u.serviceHistory)
	mux.HandleFunc("GET /services/{id}/edit", u.serviceEdit)
	mux.HandleFunc("POST /services/{id}/edit", u.serviceUpdate)
	mux.HandleFunc("POST /services/{id}/status", u.serviceStatus)
	mux.HandleFunc("POST /services/{id}/roles/add", u.serviceRoleAdd)
	mux.HandleFunc("POST /services/{id}/roles/{role}/remove", u.serviceRoleRemove)

	mux.HandleFunc("GET /requests", u.accessRequests)
	mux.HandleFunc("GET /requests/new", u.accessRequestNew)
	mux.HandleFunc("POST /requests/new", u.accessRequestCreate)
	mux.HandleFunc("GET /requests/{id}", u.accessRequestDetail)
	mux.HandleFunc("GET /requests/{id}/history", u.accessRequestHistory)
	mux.HandleFunc("POST /requests/{id}/decision", u.accessRequestDecision)
	mux.HandleFunc("POST /requests/{id}/cancel", u.accessRequestCancel)
	mux.HandleFunc("GET /approvals", u.approvals)
	mux.HandleFunc("GET /settings/password-rules", u.require(application.ActionAdministerSystem, u.passwordRules))
	mux.HandleFunc("POST /settings/password-rules", u.passwordRulesSave)
	mux.HandleFunc("GET /operations/ldap", u.require(application.ActionAdministerSystem, u.ldapReconcilerStatus))
	mux.HandleFunc("POST /operations/ldap/start", u.ldapSyncStart)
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
	if identity, ok := uiIdentity(r.Context()); ok && !p.SignedOut {
		actor := identity.Principal
		p.Actor = &actor
		p.IsAdmin = identity.IsAdmin
		p.Anywhere = identity.Anywhere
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
	u.render(w, r, http.StatusOK, "home", page{Title: "Home"})
}

// ldapSyncData is the sync status page. Found is how many entries a
// never-synced Grant found, and More how many of them the list leaves out.
type ldapSyncData struct {
	application.LDAPReconcilerStatus
	Found, More int
	Message     string
}

func (u *UI) ldapReconcilerStatus(w http.ResponseWriter, r *http.Request) {
	u.renderLDAPSync(w, r, http.StatusOK, "", "")
}

func (u *UI) renderLDAPSync(w http.ResponseWriter, r *http.Request, code int, message, failure string) {
	status, err := u.app.LDAPReconcilerStatus(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data := ldapSyncData{LDAPReconcilerStatus: status, Found: status.FoundUsers + status.FoundGroups, Message: message}
	data.More = data.Found - len(status.FoundEntries)
	u.render(w, r, code, "ldap_reconciler", page{Title: "LDAP sync status", Error: failure, Data: data})
}

// ldapSyncStart records a root owner's agreement that a never-synced Grant
// deletes the entries it found. The form carries how many entries the page
// listed, so agreeing to a list that has since grown is refused.
func (u *UI) ldapSyncStart(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	entries, err := strconv.Atoi(r.PostForm.Get("entries"))
	if err != nil {
		err = &application.AppError{Kind: application.KindValidation, Field: "entries", Message: "reload the page and try again"}
	} else {
		err = u.app.ConfirmLDAPSyncStart(r.Context(), entries)
	}
	if err != nil {
		u.renderLDAPSync(w, r, statusFor(err), "", errorMessage(err))
		return
	}
	u.renderLDAPSync(w, r, http.StatusOK, "Grant deletes the entries it found and starts syncing at its next run, within a few seconds on this server.", "")
}

func (u *UI) users(w http.ResponseWriter, r *http.Request) {
	items, err := u.app.ListUsers(r.Context())
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	rows := make([]listRow, 0, len(items))
	for _, v := range items {
		rows = append(rows, listRow{v.ID, v.Username, v.DisplayName, v.Domain, v.Status, false})
	}
	u.render(w, r, 200, "list", page{Title: "Users", Data: listData{"user", "Users", "users", rows}})
}
func (u *UI) groups(w http.ResponseWriter, r *http.Request) {
	items, err := u.app.ListGroups(r.Context())
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	rows := make([]listRow, 0, len(items))
	for _, v := range items {
		rows = append(rows, listRow{v.ID, v.Name, v.DisplayName, v.Domain, v.Status, v.Builtin || v.Protected})
	}
	u.render(w, r, 200, "list", page{Title: "Groups", Data: listData{"group", "Groups", "groups", rows}})
}
func (u *UI) roles(w http.ResponseWriter, r *http.Request) {
	items, err := u.app.ListRoles(r.Context())
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	rows := make([]listRow, 0, len(items))
	for _, v := range items {
		rows = append(rows, listRow{v.ID, v.Name, v.DisplayName, v.Domain, v.Status, v.Builtin})
	}
	u.render(w, r, 200, "list", page{Title: "Roles", Data: listData{"role", "Roles", "roles", rows}})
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

// optionalHistory returns an object's recent history, or none when the user
// may not read it.
func (u *UI) optionalHistory(ctx context.Context, entityType, entityID, fullURL string) (historyData, error) {
	data, err := u.recentHistory(ctx, entityType, entityID, fullURL)
	if application.IsKind(err, application.KindForbidden) {
		return historyData{}, nil
	}
	return data, err
}

func (u *UI) userNew(w http.ResponseWriter, r *http.Request) {
	// Someone creating a person here means it, so the welcome email starts
	// ticked. The API sends one only when asked.
	u.renderCatalogForm(w, r, 200, formData{Kind: "user", Domain: r.URL.Query().Get("domain"), UserKind: r.URL.Query().Get("kind"), CancelURL: "/users", SendPasswordLink: true}, "")
}
func (u *UI) groupNew(w http.ResponseWriter, r *http.Request) {
	u.renderCatalogForm(w, r, 200, formData{Kind: "group", Domain: r.URL.Query().Get("domain"), CancelURL: "/groups"}, "")
}
func (u *UI) roleNew(w http.ResponseWriter, r *http.Request) {
	u.renderCatalogForm(w, r, 200, formData{Kind: "role", Domain: r.URL.Query().Get("domain"), CancelURL: "/roles"}, "")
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
		UserKind: r.PostForm.Get("kind"), Surname: r.PostForm.Get("surname"), HomeDirectory: r.PostForm.Get("home_directory"), LoginShell: r.PostForm.Get("login_shell"), CancelURL: "/users",
		SendPasswordLink: r.PostForm.Get("send_password_link") == "true"}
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
	http.Redirect(w, r, "/users/"+v.ID, http.StatusSeeOther)
}
func (u *UI) groupCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := formData{Kind: "group", Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"), Description: r.PostForm.Get("description"), CancelURL: "/groups"}
	v, err := u.app.CreateGroup(r.Context(), application.CreateGroup{Name: data.Name, Domain: data.Domain, DisplayName: data.DisplayName, Description: data.Description})
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/groups/"+v.ID, http.StatusSeeOther)
}
func (u *UI) roleCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := formData{Kind: "role", Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"), Description: r.PostForm.Get("description"), CancelURL: "/roles"}
	v, err := u.app.CreateRole(r.Context(), application.CreateRole{Name: data.Name, Domain: data.Domain, DisplayName: data.DisplayName, Description: data.Description})
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/roles/"+v.ID, http.StatusSeeOther)
}

func (u *UI) userDetail(w http.ResponseWriter, r *http.Request) {
	d, err := u.app.GetUserDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	data := userDetailData{UserDetail: d, PasswordKey: u.app.ServicePasswordsConfigured(), PasswordReset: u.app.PasswordResetAvailable(),
		EmailVerification: u.app.EmailVerificationAvailable(), ResetLink: u.app.ResetLinkAvailable()}
	{
		data.History, err = u.optionalHistory(r.Context(), "user", d.User.ID, "/users/"+d.User.ID+"/history")
		if err != nil {
			u.appError(w, r, err, "/users")
			return
		}
	}
	if tokens, tokenErr := u.app.ListAPITokens(r.Context(), d.User.ID); tokenErr == nil {
		data.Tokens = newAPITokenData(tokens)
	} else if !application.IsKind(tokenErr, application.KindForbidden) {
		u.appError(w, r, tokenErr, "/users")
		return
	}
	if d.User.Kind == application.UserKindService && !d.BreakGlass {
		status, err := u.app.ServicePassword(r.Context(), d.User.Username)
		if err != nil {
			u.appError(w, r, err, "/users")
			return
		}
		data.Password = &status
	}
	u.render(w, r, 200, "user_detail", page{Title: d.User.DisplayName, Data: data, Can: u.permissions(r, "user", d.User.ID)})
}

func (u *UI) userEffectiveRoles(w http.ResponseWriter, r *http.Request) {
	u.userEffectiveAccess(w, r, "roles")
}

func (u *UI) userEffectiveGroups(w http.ResponseWriter, r *http.Request) {
	u.userEffectiveAccess(w, r, "groups")
}

func (u *UI) userEffectiveAccess(w http.ResponseWriter, r *http.Request, kind string) {
	id := r.PathValue("id")
	user, err := u.app.GetUser(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	result, err := u.app.ResolveUserAccessPage(r.Context(), id, kind, application.Page{
		After: r.URL.Query().Get("after"),
		Limit: 50,
	})
	if err != nil {
		u.appError(w, r, err, "/users/"+id)
		return
	}
	data := effectiveAccessData{
		UserID: id, Username: user.Username, DisplayName: user.DisplayName, Status: user.Status,
		Kind: kind[:len(kind)-1], KindPlural: kind, TargetPath: kind,
		Values: result.Values,
	}
	if result.HasMore && len(result.Values) > 0 {
		last := result.Values[len(result.Values)-1].Name
		data.NextURL = "/users/" + id + "/effective-" + kind + "?after=" + url.QueryEscape(last)
	}
	u.render(w, r, http.StatusOK, "user_effective_access", page{
		Title: "Effective " + kind + " for " + user.Username,
		Data:  data,
	})
}

func (u *UI) groupDetail(w http.ResponseWriter, r *http.Request) {
	d, err := u.app.GetGroupDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	data := groupDetailData{GroupDetail: d}
	{
		data.History, err = u.optionalHistory(r.Context(), "group", d.Group.ID, "/groups/"+d.Group.ID+"/history")
		if err != nil {
			u.appError(w, r, err, "/groups")
			return
		}
	}
	u.render(w, r, 200, "group_detail", page{Title: d.Group.DisplayName, Data: data, Can: u.permissions(r, "group", d.Group.ID)})
}
func (u *UI) roleDetail(w http.ResponseWriter, r *http.Request) {
	d, err := u.app.GetRoleDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	data := roleDetailData{RoleDetail: d}
	{
		data.History, err = u.optionalHistory(r.Context(), "role", d.Role.ID, "/roles/"+d.Role.ID+"/history")
		if err != nil {
			u.appError(w, r, err, "/roles")
			return
		}
	}
	u.render(w, r, 200, "role_detail", page{Title: d.Role.DisplayName, Data: data, Can: u.permissions(r, "role", d.Role.ID)})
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
	u.renderCatalogForm(w, r, 200, formData{Kind: "user", Edit: true, Name: v.Username, Domain: v.Domain, UserKind: v.Kind, DisplayName: v.DisplayName, Email: v.Email, Surname: v.Surname,
		HomeDirectory: v.HomeDirectory, LoginShell: v.LoginShell, Revision: v.Revision, CancelURL: "/users/" + v.ID}, "")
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
	u.renderCatalogForm(w, r, 200, formData{Kind: "group", Edit: true, Name: v.Name, Domain: v.Domain, DisplayName: v.DisplayName, Description: v.Description,
		Requestable: v.Requestable, ApprovalsRequired: v.ApprovalsRequired, DirectAdd: v.DirectAdd, SelfServicePasswordReset: v.SelfServicePasswordReset,
		Revision: v.Revision, CancelURL: "/groups/" + v.ID}, "")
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
		Requestable: v.Requestable, ApprovalsRequired: v.ApprovalsRequired, DirectAdd: v.DirectAdd, Revision: v.Revision, CancelURL: "/roles/" + v.ID}, "")
}

// editForm reads an edit form. Empty account paths keep their values.
func editForm(r *http.Request, kind, id string) (formData, error) {
	rev, err := revision(r)
	data := formData{Kind: kind, Edit: true, Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"),
		Email: r.PostForm.Get("email"), Surname: r.PostForm.Get("surname"), HomeDirectory: r.PostForm.Get("home_directory"),
		LoginShell: r.PostForm.Get("login_shell"), Description: r.PostForm.Get("description"), UserKind: r.PostForm.Get("kind"),
		Requestable: r.PostForm.Get("requestable") == "true", DirectAdd: r.PostForm.Get("direct_add") == "true",
		SelfServicePasswordReset: r.PostForm.Get("self_service_password_reset") == "true", PasswordResetShown: r.PostForm.Get("password_reset_setting") == "shown",
		Revision: rev, CancelURL: "/" + kind + "s/" + id}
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
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/users/"+id, http.StatusSeeOther)
}
func (u *UI) groupUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data, err := editForm(r, "group", id)
	if err == nil {
		// Only root owners get the checkbox. Anyone else's form leaves the
		// setting as it is, instead of turning it off by its absence.
		var reset *bool
		if data.PasswordResetShown {
			reset = &data.SelfServicePasswordReset
		}
		_, err = u.app.PatchGroup(r.Context(), application.GroupPatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description, Domain: &data.Domain,
			Requestable: &data.Requestable, ApprovalsRequired: &data.ApprovalsRequired, DirectAdd: &data.DirectAdd, SelfServicePasswordReset: reset,
			ExpectedRevision: data.Revision})
	}
	if err != nil {
		if group, readErr := u.app.GetGroup(r.Context(), id); readErr == nil && !data.PasswordResetShown {
			data.SelfServicePasswordReset = group.SelfServicePasswordReset
		}
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/groups/"+id, http.StatusSeeOther)
}
func (u *UI) roleUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data, err := editForm(r, "role", id)
	if err == nil {
		_, err = u.app.PatchRole(r.Context(), application.RolePatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description, Domain: &data.Domain,
			Requestable: &data.Requestable, ApprovalsRequired: &data.ApprovalsRequired, DirectAdd: &data.DirectAdd, ExpectedRevision: data.Revision})
	}
	if err != nil {
		u.renderCatalogForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/roles/"+id, http.StatusSeeOther)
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
	http.Redirect(w, r, base, http.StatusSeeOther)
}

type relFunc func() (application.RelationshipResult, error)

func (u *UI) relationship(w http.ResponseWriter, r *http.Request, back string, fn relFunc) {
	if !u.mutationOK(w, r) {
		return
	}
	if _, err := fn(); err != nil {
		u.appError(w, r, err, back)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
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
	u.relationship(w, r, "/users/"+id, func() (application.RelationshipResult, error) {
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
	u.relationship(w, r, "/users/"+id, func() (application.RelationshipResult, error) {
		user, err := u.app.GetUser(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveRoleFromUserByName(r.Context(), application.UserRoleNameCommand{Username: user.Username, RoleName: r.PathValue("target")})
	})
}
func (u *UI) groupUserAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/groups/"+id, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddUserToGroupByName(r.Context(), application.UserGroupNameCommand{Username: r.PostForm.Get("username"), GroupName: group.Name})
	})
}
func (u *UI) groupUserRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/groups/"+id, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveUserFromGroupByName(r.Context(), application.UserGroupNameCommand{Username: r.PathValue("target"), GroupName: group.Name})
	})
}
func (u *UI) groupGrantAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/groups/"+id, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddGroupGrantByName(r.Context(), application.GroupGrantNameCommand{GroupName: group.Name, GrantedGroupName: r.PostForm.Get("granted_group_name")})
	})
}
func (u *UI) groupGrantRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/groups/"+id, func() (application.RelationshipResult, error) {
		group, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveGroupGrantByName(r.Context(), application.GroupGrantNameCommand{GroupName: group.Name, GrantedGroupName: r.PathValue("target")})
	})
}
func (u *UI) roleUserAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/roles/"+id, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AssignRoleToUserByName(r.Context(), application.UserRoleNameCommand{Username: r.PostForm.Get("username"), RoleName: role.Name})
	})
}
func (u *UI) roleUserRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/roles/"+id, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.RemoveRoleFromUserByName(r.Context(), application.UserRoleNameCommand{Username: r.PathValue("target"), RoleName: role.Name})
	})
}
func (u *UI) roleGroupGrantAdd(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/roles/"+id, func() (application.RelationshipResult, error) {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return application.RelationshipResult{}, err
		}
		return u.app.AddRoleGroupGrantByName(r.Context(), application.RoleGroupNameCommand{RoleName: role.Name, GroupName: r.PostForm.Get("granted_group_name")})
	})
}
func (u *UI) roleGroupGrantRemove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u.relationship(w, r, "/roles/"+id, func() (application.RelationshipResult, error) {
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
	status := statusFor(err)
	message := errorMessage(err)
	u.render(w, r, status, "error", page{Title: "Request failed", Error: message, Data: errorData{Heading: http.StatusText(status), Message: message, BackURL: back}})
}
func (u *UI) notFound(w http.ResponseWriter, r *http.Request) {
	u.render(w, r, 404, "error", page{Title: "Not found", Data: errorData{Heading: "Not found", Message: "That page does not exist.", BackURL: "/"}})
}
