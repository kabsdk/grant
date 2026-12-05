package accounthttp

import (
	"context"
	"errors"
	"grant/internal/clock"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
	"grant/web"
)

// Commands is everything the public pages may ask of Grant. Every command
// derives the person from its credential; none selects a target, reaches the
// database or directory directly, or grants management authority.
// *accounts.Service implements it.
type Commands interface {
	Ready(context.Context) error
	CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error)
	Context(context.Context, p.Secret, []p.Family) (*p.Context, error)
	LoginLDAP(context.Context, p.Secret, p.LDAPSignIn) (*p.AccountCredential, error)
	BeginOIDC(context.Context, p.Secret, p.BrowserContext) (*accounts.OIDCStart, error)
	CompleteOIDC(ctx context.Context, correlation p.Secret, state, code string, ip *p.ClientIP) (*p.AccountCredential, error)
	OwnAccount(context.Context, p.Secret) (*p.Account, error)
	UpdateOwnProfile(context.Context, p.Secret, p.ProfileUpdate) (*p.Profile, error)
	Logout(context.Context, p.Secret, p.EmptyMutation) error
	Rotate(context.Context, p.Secret, p.EmptyMutation) (*p.AccountCredential, error)
	RequestCurrentEmailVerification(context.Context, p.Secret, p.EmptyMutation) (*p.Workflow, error)
	GetCurrentEmailVerification(context.Context, p.Secret) (*p.Workflow, error)
	RecordMailboxProof(context.Context, p.Secret, p.EmailProof) (*p.Workflow, error)
	CancelCurrentEmailVerification(context.Context, p.Secret, p.ID, p.EmptyMutation) (*p.Workflow, error)
	RequestEmailChange(context.Context, p.Secret, p.EmailChangeRequest) (*p.Workflow, error)
	ResendEmailChange(context.Context, p.Secret, p.ID, p.EmptyMutation) (*p.Workflow, error)
	CancelEmailChange(context.Context, p.Secret, p.ID, p.EmptyMutation) (*p.Workflow, error)
	ActivateEmailChange(context.Context, p.Secret, p.ID, p.EmptyMutation) (*p.Workflow, error)
	ConfirmEmailFromLink(context.Context, p.Secret, p.LimitedProof) error
	CancelEmailFromLink(context.Context, p.Secret, p.LimitedProof) error
	ChangePassword(context.Context, p.Secret, p.PasswordChange) (*p.PasswordOperation, error)
	LatestOwnPasswordOperation(context.Context, p.Secret) (*p.PasswordOperation, error)
	PasswordPolicy(context.Context, p.Secret) (*p.PasswordPolicy, error)
	RedeemEnrollmentProof(context.Context, p.Secret, p.LimitedProof) (*p.EnrollmentCredential, error)
	CompleteEnrollment(context.Context, p.Secret, p.PasswordCompletion) (*p.PasswordOperation, error)
	RequestRecovery(context.Context, p.Secret, p.RecoveryRequest) (*p.RecoveryAccepted, error)
	RedeemRecoveryProof(context.Context, p.Secret, p.LimitedProof) (*p.ResetCredential, error)
	LinkStatus(context.Context, p.Secret, p.LimitedProof) (*p.LinkStatus, error)
	VerifyEmailFromLink(context.Context, p.Secret, p.LimitedProof) (string, error)
	Services(context.Context, p.Secret) (*p.ServiceCatalog, error)
	RequestServiceRole(context.Context, p.Secret, p.ServiceRoleRequest) error
	WithdrawServiceRequest(context.Context, p.Secret, p.ID, p.EmptyMutation) error
	RequestNav(context.Context, p.Secret) (*p.RequestNav, error)
	Requests(context.Context, p.Secret, p.RequestQuery) (*p.RequestList, error)
	Request(context.Context, p.Secret, p.ID) (*p.RequestDetail, error)
	DecideRequest(context.Context, p.Secret, p.ID, p.RequestDecision) (*p.DecisionOutcome, error)
	CompleteRecovery(context.Context, p.Secret, p.PasswordCompletion) (*p.PasswordOperation, error)
}

type page struct {
	CurrentVerificationMessage, PendingEmailMessage string
	View                                            string
	PasswordMessage                                 string
	PasswordPending                                 bool
	Login                                           bool
	SignInMethod, ProviderName                      string
	Message                                         string
	Username                                        string
	CSRF                                            p.Secret
	DisplayName, Surname                            string
	Revision                                        p.Revision
	Email                                           p.Email
	Expires                                         p.Time
	Conflict                                        bool
	Current                                         p.Profile
	Verification                                    bool
	Verified                                        bool
	Pending                                         *p.Workflow
	CurrentVerification                             *p.Workflow
	EmailChange                                     bool
	Projection                                      p.Projection
	PasswordChange                                  bool
	PasswordPolicy                                  p.PasswordPolicy
	RecoveryURL                                     string
	Services                                        []p.CatalogService
	Find                                            *findView
	Access                                          []accessRow
	// Nav is the menu's counts; Waits what the overview says waits for the
	// person.
	Nav   *p.RequestNav
	Waits []waitRow
	// Mine is Your requests, Approvals the requests the person decides, and
	// Request one request under Section, requests or approvals.
	Mine      *yourRequests
	Approvals *approvalsView
	Request   *requestView
	Section   string
	// Theme is the look the person chose for My account: light, dark or
	// empty for the system's.
	Theme string
	// ResetBlockedBy explains, one line per group, why Forgot password is
	// off for the person.
	ResetBlockedBy []string
}

// accessRow is something the person has, on the overview: a role from
// Services, until when, and whether they wait to keep it longer (Waiting is
// that request's page) or may ask to (Keep is the ask form on Services); or
// another role or group they hold, Technical its name. Through names what
// gives a role they don't hold themselves; Until is then that one's last day.
type accessRow struct {
	Name, Technical, Service, Through, Until, In, Waiting, Keep string
}

// waitRow is something that waits for the person, on the overview.
type waitRow struct {
	Title, Hint, URL, Action string
	Ghost                    bool
}

var formPage = template.Must(template.New("").ParseFS(web.Assets,
	"templates/account_base.html", "templates/account_login.html", "templates/account.html", "templates/account_result.html", "templates/account_email.html", "templates/account_enrollment.html"))

type accountPageFrame struct {
	// Organization names the header's organization, if set.
	Title, Error, Organization string
	SelfService, IsAdmin       bool
	Actor                      *accountActor
	CSRF                       p.Secret
	Data                       any
	// Theme is the person's look for <html>; Nav and Area the menu's counts
	// and the page it marks.
	Theme, Area string
	Nav         *p.RequestNav
}
type accountActor struct{ Username string }
type accountLoginData struct {
	Username, Next, Method, ProviderName string
	BreakGlass, SelfService              bool
	RecoveryURL                          string
}

func render(w http.ResponseWriter, status int, data page) {
	data.Theme = themeOf(w)
	frame := accountPageFrame{Title: "My account", Organization: organizationOf(w), SelfService: true, CSRF: data.CSRF, Data: data, Theme: data.Theme, Nav: data.Nav, Area: "home"}
	name := "account"
	if data.Login {
		name, frame.Title, frame.Error = "login", "Sign in", data.Message
		frame.Data = accountLoginData{Username: data.Username, Method: data.SignInMethod, ProviderName: data.ProviderName, SelfService: true, RecoveryURL: "/forgot-password"}
	} else {
		switch data.View {
		case "profile":
			frame.Title = "Edit profile"
		case "email":
			frame.Title = "Change email"
		case "password":
			frame.Title = "Change password"
		case "services":
			frame.Title, frame.Area = "Services", "services"
		case "requests":
			frame.Title, frame.Area = "Your requests", "requests"
		case "approvals":
			frame.Title, frame.Area = "Approvals", "approvals"
		case "request":
			frame.Title, frame.Area = "Request", data.Section
		}
		frame.Actor = &accountActor{Username: data.Username}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	formPage.ExecuteTemplate(w, name, frame)
}

func (h *Handler) setCredential(w http.ResponseWriter, family p.Family, token p.Secret, expires p.Time) error {
	t, err := time.Parse(time.RFC3339Nano, string(expires))
	if err != nil {
		return err
	}
	cookie, err := h.cookie(family, token, t)
	if err != nil {
		return err
	}
	http.SetCookie(w, cookie)
	return nil
}

// knownCodes are the outcomes a page may explain. Anything else is reported
// as a temporary failure, never as raw detail.
var knownCodes = map[string]bool{
	"authentication_required": true, "authentication_failed": true, "fresh_authentication_required": true,
	"origin_invalid": true, "csrf_invalid": true, "invalid_request": true, "proof_invalid_or_expired": true,
	"state_changed": true, "operation_in_progress": true, "password_policy_rejected": true, "password_too_long": true,
	"rate_limited": true, "not_found": true, "mode_disabled": true, "email_in_use": true, "temporarily_locked": true,
	"directory_unavailable": true,
}

// typedUsername is what someone typed into a username field. Usernames are
// lowercase, so "Alice" means alice.
func typedUsername(value string) p.Username {
	return p.Username(strings.ToLower(strings.TrimSpace(value)))
}

func category(err error) string {
	var safe *accounts.Error
	if errors.As(err, &safe) && knownCodes[safe.Code] {
		return safe.Code
	}
	return "temporarily_unavailable"
}

// statusOf is the HTTP status that goes with a command failure.
func statusOf(err error) int {
	status, _ := failure(err)
	return status
}

// profileRules is what the profile form says when a name breaks
// internal/profile's rules. Invisible characters are named because people
// can't see them in the field they typed or pasted into.
const profileRules = "Use a nonempty display name and single-line names within the length limits, without invisible characters such as zero-width spaces or text direction controls."

func failure(err error) (int, string) {
	switch category(err) {
	case "authentication_failed":
		return 401, "The username or password was not accepted."
	case "fresh_authentication_required":
		return 401, "Confirm your identity again to continue this change."
	case "proof_invalid_or_expired":
		return 400, "This link no longer works. Sign in to the account that asked for it, or send another email."
	case "authentication_required":
		return 401, "Your session has expired. Sign in again."
	case "csrf_invalid", "origin_invalid":
		return 403, "This form is no longer valid. Reload the page and try again."
	case "state_changed":
		return 409, "Your profile changed elsewhere. Your edits are retained below; reload your account to review the saved values."
	case "password_policy_rejected":
		return 422, "The new passwords must match and meet the password requirements. Avoid common passwords."
	case "password_too_long":
		return 422, "Your password must be no more than 64 characters."
	case "operation_in_progress":
		return 409, "Another password change is still running. Wait a moment and try again."
	case "email_in_use":
		return 409, "This email address already belongs to another account. Use a different address, or ask your administrator."
	case "invalid_request":
		return 400, profileRules
	case "rate_limited":
		return 429, "Too many attempts. " + tryAgain(err)
	case "temporarily_locked":
		// Unknown usernames lock the same way, so this reveals nothing
		// about whether the account exists.
		return 429, "Too many wrong passwords were tried for this username. Wait a while and try again, or use a browser you have signed in with before."
	case "mode_disabled":
		return 503, "This account feature is not available yet."
	case "directory_unavailable":
		return 503, "Sign-in isn't available right now: My account can't reach the directory. Try again in a few minutes."
	default:
		return 503, "Your account is temporarily unavailable. Try again later."
	}
}

// tryAgain says when a rate-limited request may be made again.
func tryAgain(err error) string {
	var safe *accounts.Error
	if errors.As(err, &safe) && !safe.RetryAt.IsZero() {
		return "Try again at " + clock.Clock(safe.RetryAt) + "."
	}
	return "Try again later."
}

// form accepts only one value for each declared field and only URL-encoded
// bodies. Query parameters, multipart uploads and security-field additions
// cannot turn into commands. No submitted password is rendered or logged.
func form(w http.ResponseWriter, r *http.Request, names ...string) (url.Values, error) {
	return formOf(w, r, names)
}

// formOf is form for a page whose form has one of several field sets.
func formOf(w http.ResponseWriter, r *http.Request, sets ...[]string) (url.Values, error) {
	if len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, errors.New("invalid form")
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || len(params) > 1 || len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8") {
		return nil, errors.New("invalid form")
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.MaxRequest))
	if err != nil || !utf8.Valid(data) {
		return nil, errors.New("invalid form")
	}
	values, err := url.ParseQuery(string(data))
	if err != nil {
		return nil, errors.New("invalid form")
	}
next:
	for _, names := range sets {
		if len(values) != len(names) {
			continue
		}
		for _, name := range names {
			if len(values[name]) != 1 || !utf8.ValidString(values.Get(name)) {
				continue next
			}
		}
		return values, nil
	}
	return nil, errors.New("invalid form")
}

// validDTO lets a page report a form mistake before calling a command. The
// command checks the same rules again.
func validDTO(value any) bool { return p.Valid(value) }
func (h *Handler) browserContext(r *http.Request, token p.Secret) p.BrowserContext {
	ip, _ := ClientIP(r, h.config)
	address := p.ClientIP(ip.String())
	return p.BrowserContext{Origin: h.config.Origin, CSRFToken: token, ClientIP: &address}
}

// administratorNote answers someone who signs in as administrator here.
const administratorNote = "administrator signs in to Management, with Recovery sign in, not here."

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request, backend Commands, status int, message, username string) {
	var data *p.Context
	if token, err := h.readCookie(r, p.PreauthenticationFamily); err == nil {
		data, err = backend.Context(r.Context(), token, []p.Family{p.PreauthenticationFamily})
		if err != nil && category(err) != "authentication_required" {
			code, msg := failure(err)
			http.Error(w, msg, code)
			return
		}
	}
	if data == nil {
		ip, _ := ClientIP(r, h.config)
		address := p.ClientIP(ip.String())
		issued, err := backend.CreatePreauthentication(r.Context(), p.PreauthRequest{Origin: h.config.Origin, ClientIP: &address})
		if err != nil {
			code, msg := failure(err)
			http.Error(w, msg, code)
			return
		}
		if h.setCredential(w, p.PreauthenticationFamily, issued.Token, issued.ExpiresAt) != nil {
			http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
			return
		}
		data = &p.Context{Family: issued.Family, CSRFToken: issued.CSRFToken, ExpiresAt: issued.ExpiresAt}
	}
	render(w, status, page{Login: true, Message: message, Username: username, CSRF: data.CSRFToken,
		SignInMethod: h.config.SignInMethod, ProviderName: h.config.ProviderName})
}
func (h *Handler) accountPage(w http.ResponseWriter, r *http.Request, backend Commands, token p.Secret, status int, message string, entered *p.ProfileUpdate, conflict bool) {
	account, err := backend.OwnAccount(r.Context(), token)
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	data, err := backend.Context(r.Context(), token, []p.Family{p.AccountFamily})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	if h.setCredential(w, p.AccountFamily, token, data.ExpiresAt) != nil {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	p := page{Message: message, Username: string(account.Username), CSRF: data.CSRFToken, DisplayName: account.Profile.DisplayName, Surname: account.Profile.Surname, Revision: account.Profile.Revision, Email: account.Email.Address, Expires: data.ExpiresAt, Conflict: conflict, Current: account.Profile}
	p.Verified, p.Pending, p.Projection = account.Email.Verified, account.PendingEmail, account.DirectoryProjection
	p.PasswordPolicy = account.PasswordPolicy
	p.ResetBlockedBy = account.PasswordResetBlockedBy
	switch r.URL.Path {
	case "/account/profile":
		if entered != nil || r.Method == "GET" {
			p.View = "profile"
		}
	case "/account/password":
		p.View = "password"
	case "/account/email", "/email/change", "/email/change/resend", "/email/change/cancel", "/email/change/activate", "/email/confirm":
		p.View = "email"
	}
	operation, err := backend.LatestOwnPasswordOperation(r.Context(), token)
	if err != nil && category(err) != "not_found" {
		h.accountError(w, r, err)
		return
	}
	p.PasswordMessage, p.PasswordPending = passwordMessage(operation)
	// The page offers what the commands report this person can do now.
	for _, action := range account.Actions {
		switch action {
		case "change_password":
			p.PasswordChange = true
		case "verify_email":
			p.Verification = true
		case "change_email":
			p.EmailChange = true
		}
	}
	if p.PasswordPending {
		p.PasswordChange = false
	}
	if r.URL.Path == "/email/confirm" && (p.Pending == nil || p.Pending.Purpose != "email_change") {
		p.View = ""
	}
	if p.Nav, err = backend.RequestNav(r.Context(), token); err != nil {
		h.accountError(w, r, err)
		return
	}
	// The overview lists what waits for the person and what they have from
	// Services.
	var mine *requestList
	if p.View == "" {
		catalog, err := backend.Services(r.Context(), token)
		if err != nil {
			h.accountError(w, r, err)
			return
		}
		p.Access = accessRows(catalog)
		if mine, err = backend.Requests(r.Context(), token, pendingRequests); err != nil {
			h.accountError(w, r, err)
			return
		}
	}
	if p.Pending != nil && p.Pending.Purpose == "current_email_verification" {
		p.CurrentVerification = p.Pending
	}
	if p.EmailChange && p.Verification {
		p.CurrentVerification, err = backend.GetCurrentEmailVerification(r.Context(), token)
		if err != nil && category(err) != "not_found" {
			h.accountError(w, r, err)
			return
		}
	}
	if p.CurrentVerification != nil {
		p.CurrentVerificationMessage = mailMessage(p.CurrentVerification.MailStatus)
	}
	if p.Pending != nil {
		p.PendingEmailMessage = mailMessage(p.Pending.MailStatus)
	}
	if entered != nil {
		p.DisplayName, p.Surname, p.Revision = entered.DisplayName, entered.Surname, entered.ExpectedRevision
	}
	if p.View == "" {
		p.Waits = p.waits(mine)
	}
	render(w, status, p)
}
func (h *Handler) accountError(w http.ResponseWriter, r *http.Request, err error) {
	if category(err) == "authentication_required" {
		h.clearCookie(w, p.AccountFamily)
		Redirect(w, r, "/login")
		return
	}
	status, message := failure(err)
	accountResult(w, status, "My account", resultPage{Message: message, NextURL: "/account", NextLabel: "Try again"})
}

func (h *Handler) browser(w http.ResponseWriter, r *http.Request, backend Commands) {
	// Refuse ambiguous credentials before selecting a route/family.
	for family := range cookieNames {
		name := h.cookieName(family)
		count := 0
		for _, cookie := range r.Cookies() {
			if cookie.Name == name {
				count++
			}
		}
		if count > 1 {
			http.Error(w, "Invalid request.", 400)
			return
		}
	}
	if _, _, _, ok := requestRoute(r.URL.Path); ok {
		h.request(w, r, backend)
		return
	}
	switch r.URL.Path {
	case "/forgot-password", "/reset-password", "/reset-password/status", "/reset-password/prove", "/reset-password/complete", "/reset-password/confirmation.js":
		h.recovery(w, r, backend)
		return
	case "/enroll", "/enroll/prove", "/enroll/complete", "/enroll/confirmation.js":
		h.enrollment(w, r, backend)
		return
	case "/account/services", "/account/services/request":
		h.services(w, r, backend)
		return
	case "/account/requests":
		h.yourRequestsPage(w, r, backend)
		return
	case "/account/approvals", "/account/decided":
		h.approvalsPage(w, r, backend)
		return
	case "/account/theme":
		h.setTheme(w, r, backend)
		return
	case "/account/password":
		if r.Method == "GET" {
			token, err := h.readCookie(r, p.AccountFamily)
			if err != nil {
				Redirect(w, r, "/login")
				return
			}
			h.accountPage(w, r, backend, token, 200, "", nil, false)
			return
		}
		h.passwordChange(w, r, backend)
		return
	case "/email/change", "/email/change/resend", "/email/change/cancel", "/email/change/activate", "/email/cancel-link":
		h.emailChange(w, r, backend)
		return
	case "/email/verify", "/email/confirm", "/email/confirm/link", "/email/confirm/continue", "/email/verification/cancel", "/email/confirmation.js":
		h.verification(w, r, backend)
		return
	case "/login/oidc":
		h.oidcStart(w, r, backend)
		return
	case "/login/oidc/callback":
		h.oidcCallback(w, r, backend)
		return
	case "/", "/login":
		if r.Method == "GET" {
			if token, err := h.readCookie(r, p.AccountFamily); err == nil {
				if _, err = backend.Context(r.Context(), token, []p.Family{p.AccountFamily}); err == nil {
					Redirect(w, r, "/account")
					return
				} else if category(err) != "authentication_required" {
					h.accountError(w, r, err)
					return
				}
				h.clearCookie(w, p.AccountFamily)
			}
			h.loginPage(w, r, backend, 200, "", "")
			return
		}
		// With single sign-on there is no password form to post, so a
		// posted password gets the answer of an unknown route.
		if h.config.SignInMethod != "ldap" {
			http.Error(w, "Not found.", http.StatusNotFound)
			return
		}
		values, err := form(w, r, "username", "password", "csrf_token")
		if err != nil {
			accountResult(w, 400, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
			return
		}
		token, err := h.readCookie(r, p.PreauthenticationFamily)
		if err != nil {
			h.loginPage(w, r, backend, 401, "Your sign-in form expired. Try again.", values.Get("username"))
			return
		}
		// The browser's known-browser cookie, if it has one (accounts.knownBrowser):
		// a missing or malformed one just means an unknown browser.
		known, _ := h.readCookie(r, p.KnownBrowserFamily)
		request := p.LDAPSignIn{Username: typedUsername(values.Get("username")), Password: p.Password(values.Get("password")), KnownBrowser: known, BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
		if !validDTO(request) {
			h.loginPage(w, r, backend, 400, "Enter a valid username and password.", values.Get("username"))
			return
		}
		issued, err := backend.LoginLDAP(r.Context(), token, request)
		if err != nil {
			status, msg := failure(err)
			if category(err) == "authentication_failed" && strings.EqualFold(strings.TrimSpace(values.Get("username")), "administrator") {
				msg = administratorNote
			}
			h.loginPage(w, r, backend, status, msg, values.Get("username"))
			return
		}
		if h.setCredential(w, p.AccountFamily, issued.Token, issued.ExpiresAt) != nil {
			http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
			return
		}
		// Renewed at every password sign-in, so a browser in use stays known.
		// Without it the person is merely an unknown browser next time.
		if issued.KnownBrowser != "" {
			_ = h.setCredential(w, p.KnownBrowserFamily, issued.KnownBrowser, issued.KnownBrowserExpiresAt)
		}
		h.clearCookie(w, p.PreauthenticationFamily)
		Redirect(w, r, "/account")
	case "/account", "/account/profile", "/account/email", "/logout", "/account/session":
		token, err := h.readCookie(r, p.AccountFamily)
		if err != nil {
			h.clearCookie(w, p.AccountFamily)
			Redirect(w, r, "/login")
			return
		}
		if r.Method == "GET" {
			h.accountPage(w, r, backend, token, 200, "", nil, false)
			return
		}
		if r.URL.Path == "/account/email" {
			accountResult(w, 503, "Change email", resultPage{Message: "Open Change email to review your account before making a change.", NextURL: "/account/email", NextLabel: "Change email"})
			return
		}
		if r.URL.Path == "/account/profile" {
			values, err := form(w, r, "display_name", "surname", "expected_revision", "csrf_token")
			if err != nil {
				accountResult(w, 400, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
				return
			}
			revision, err := strconv.ParseInt(values.Get("expected_revision"), 10, 64)
			if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != values.Get("expected_revision") {
				accountResult(w, 400, "Edit profile", resultPage{Message: "Your profile changed. Reload the saved profile and try again.", NextURL: "/account/profile", NextLabel: "Edit profile"})
				return
			}
			request := p.ProfileUpdate{DisplayName: values.Get("display_name"), Surname: values.Get("surname"), ExpectedRevision: p.Revision(revision), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
			if !validDTO(request) {
				h.accountPage(w, r, backend, token, 400, profileRules, &request, false)
				return
			}
			if _, err = backend.UpdateOwnProfile(r.Context(), token, request); err != nil {
				if category(err) == "authentication_required" {
					h.accountError(w, r, err)
					return
				}
				status, msg := failure(err)
				h.accountPage(w, r, backend, token, status, msg, &request, category(err) == "state_changed")
				return
			}
			h.accountPage(w, r, backend, token, 200, "Profile saved.", nil, false)
			return
		}
		values, err := form(w, r, "csrf_token")
		if err != nil {
			accountResult(w, 400, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
			return
		}
		request := p.EmptyMutation{BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
		if !validDTO(request) {
			accountResult(w, 400, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
			return
		}
		if r.URL.Path == "/logout" {
			if err = backend.Logout(r.Context(), token, request); err != nil {
				h.accountError(w, r, err)
				return
			}
			h.clearCookie(w, p.AccountFamily)
			h.clearCookie(w, p.PreauthenticationFamily)
			Redirect(w, r, "/login")
			return
		}
		issued, err := backend.Rotate(r.Context(), token, request)
		if err != nil {
			h.accountError(w, r, err)
			return
		}
		if h.setCredential(w, p.AccountFamily, issued.Token, issued.ExpiresAt) != nil {
			http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
			return
		}
		h.accountPage(w, r, backend, issued.Token, 200, "You stay signed in until "+signedInUntil(issued.ExpiresAt)+".", nil, false)
	default:
		http.Error(w, "This account feature is not available yet.", http.StatusServiceUnavailable)
	}
}
