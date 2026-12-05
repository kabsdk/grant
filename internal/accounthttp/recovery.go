package accounthttp

import (
	"errors"
	"html/template"
	"io"
	"net/http"
	"strconv"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
	"grant/web"
)

var recoveryPages = template.Must(template.New("").ParseFS(web.Assets, "templates/account_base.html", "templates/account_recovery.html"))

// recoveryScript moves the token from the link into the form, then asks
// whether the link still works so a used or expired one is explained at once.
// Another link opened in the same tab changes only the fragment, so reload.
const recoveryScript = `"use strict"; (() => { window.addEventListener("hashchange", () => window.location.reload()); const fragment=window.location.hash; window.history.replaceState(null,"","/reset-password"); const match=/^#token=([A-Za-z0-9_-]{43})$/.exec(fragment); const field=document.getElementById("reset-token"); if (!field || !match) { return; } field.value=match[1];
fetch("/reset-password/status", {method: "POST", body: new URLSearchParams(new FormData(field.form))}).then((r) => r.ok ? r.text().then((message) => [message, r.headers.get("Link-State")]) : ["", ""]).then(([message, state]) => { if (!message) { return; } const status=document.getElementById("link-status"); status.textContent=message; status.hidden=false; document.getElementById("link-continue").hidden=true; const used=document.getElementById("link-used"); if (used && state === "used") { used.hidden=false; } }).catch(() => {}); })();`

type recoveryPageData struct {
	Request, Proof, Limited, Result, Retry, Done bool
	// SignInOnly pages offer nothing but the way back to sign in: asking
	// again from them would send nothing.
	SignInOnly bool
	// Hint follows the message: what to do if it doesn't work out.
	Message, Hint, SignInURL string
	Policy                   p.PasswordPolicy
}

// refusedPassword is what a person is told when the directory refused the
// password they chose, such as one they used before.
const refusedPassword = "Not changed: it may be one you used before. Choose another."

func (h *Handler) renderRecovery(w http.ResponseWriter, status int, title string, csrf p.Secret, data recoveryPageData) {
	data.SignInURL = "/login"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.WriteHeader(status)
	recoveryPages.ExecuteTemplate(w, "account-recovery", accountPageFrame{Title: title, Organization: organizationOf(w), SelfService: true, CSRF: csrf, Data: data, Theme: themeOf(w)})
}

func (h *Handler) recoveryPreauth(w http.ResponseWriter, r *http.Request, b Commands) (*p.Context, error) {
	if token, err := h.readCookie(r, p.PreauthenticationFamily); err == nil {
		c, err := b.Context(r.Context(), token, []p.Family{p.PreauthenticationFamily})
		if err == nil || category(err) != "authentication_required" {
			return c, err
		}
	}
	ip, _ := ClientIP(r, h.config)
	address := p.ClientIP(ip.String())
	issued, err := b.CreatePreauthentication(r.Context(), p.PreauthRequest{Origin: h.config.Origin, ClientIP: &address})
	if err != nil {
		return nil, err
	}
	if err = h.setCredential(w, p.PreauthenticationFamily, issued.Token, issued.ExpiresAt); err != nil {
		return nil, err
	}
	return &p.Context{Family: issued.Family, CSRFToken: issued.CSRFToken, ExpiresAt: issued.ExpiresAt}, nil
}

func recoveryFailure(err error) (int, string) {
	switch category(err) {
	case "proof_invalid_or_expired":
		return 400, "This reset link doesn't work any more. Ask for a new link, or finish the reset already open in this browser."
	case "authentication_required":
		return 401, "This reset has timed out. Ask for a new link."
	case "state_changed":
		return 409, "Your account or password requirements changed. Reload the reset form and try again."
	case "invalid_request":
		return 400, "This form is invalid. Open your email link again and try again."
	default:
		return failure(err)
	}
}

func (h *Handler) recovery(w http.ResponseWriter, r *http.Request, b Commands) {
	if r.URL.Path == "/reset-password" || r.URL.Path == "/reset-password/complete" {
		if token, err := h.readCookie(r, p.EnrollmentFamily); err == nil {
			if _, err = b.Context(r.Context(), token, []p.Family{p.EnrollmentFamily}); err == nil || category(err) != "authentication_required" {
				h.enrollment(w, r, b)
				return
			}
			h.clearCookie(w, p.EnrollmentFamily)
		}
	}
	if r.URL.Path == "/reset-password/status" {
		h.linkStatus(w, r, b)
		return
	}
	if r.URL.Path == "/reset-password/confirmation.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, recoveryScript)
		return
	}
	if r.Method == "GET" {
		data := recoveryPageData{Request: r.URL.Path == "/forgot-password", Proof: r.URL.Path == "/reset-password"}
		if data.Proof {
			if token, err := h.readCookie(r, p.ResetFamily); err == nil {
				c, err := b.Context(r.Context(), token, []p.Family{p.ResetFamily})
				if err == nil {
					policy, err := b.PasswordPolicy(r.Context(), token)
					if err != nil {
						code, msg := recoveryFailure(err)
						h.renderRecovery(w, code, "Reset password", "", recoveryPageData{Message: msg, Result: true})
						return
					}
					data.Proof, data.Limited, data.Policy = false, true, *policy
					h.renderRecovery(w, 200, "Reset password", c.CSRFToken, data)
					return
				}
				if category(err) != "authentication_required" {
					code, msg := recoveryFailure(err)
					h.renderRecovery(w, code, "Reset password", "", recoveryPageData{Message: msg, Result: true})
					return
				}
				h.clearCookie(w, p.ResetFamily)
			}
		}
		c, err := h.recoveryPreauth(w, r, b)
		if err != nil {
			code, msg := recoveryFailure(err)
			h.renderRecovery(w, code, "Forgot password", "", recoveryPageData{Message: msg, Result: true})
			return
		}
		title := "Forgot password"
		if data.Proof {
			title = "Reset password"
		}
		h.renderRecovery(w, 200, title, c.CSRFToken, data)
		return
	}
	if r.URL.Path == "/forgot-password" || r.URL.Path == "/reset-password/prove" {
		pre, err := h.readCookie(r, p.PreauthenticationFamily)
		if err != nil {
			h.renderRecovery(w, 401, "Forgot password", "", recoveryPageData{Message: "Reload the page and try again.", Result: true})
			return
		}
		field := "username"
		if r.URL.Path == "/reset-password/prove" {
			field = "token"
		}
		values, err := form(w, r, "csrf_token", field)
		if err != nil {
			h.renderRecovery(w, 400, "Forgot password", "", recoveryPageData{Message: "Invalid form. Reload the page and try again.", Result: true})
			return
		}
		browser := h.browserContext(r, p.Secret(values.Get("csrf_token")))
		if field == "username" {
			request := p.RecoveryRequest{Username: typedUsername(values.Get(field)), BrowserContext: browser}
			if !validDTO(request) {
				h.renderRecovery(w, 400, "Forgot password", "", recoveryPageData{Message: "Enter a valid username.", Result: true})
				return
			}
			out, err := b.RequestRecovery(r.Context(), pre, request)
			if category(err) == "rate_limited" {
				// The address's own limit (accounts.RequestRecovery), whatever
				// username it typed. The window is 15 minutes at most.
				w.Header().Set("Retry-After", "900")
				h.renderRecovery(w, 429, "Too many requests", "", recoveryPageData{Message: "Your network asked for too many reset links. " + tryAgain(err), SignInOnly: true})
				return
			}
			if err != nil {
				code, msg := recoveryFailure(err)
				h.renderRecovery(w, code, "Forgot password", "", recoveryPageData{Message: msg, Result: true})
				return
			}
			h.renderRecovery(w, 202, "Check your email", "", recoveryPageData{Message: out.Message, Hint: "Nothing within a few minutes? Ask your administrator for a reset link.", SignInOnly: true})
			return
		}
		request := p.LimitedProof{Token: p.Secret(values.Get(field)), BrowserContext: browser}
		if !validDTO(request) {
			h.renderRecovery(w, 400, "Reset password", "", recoveryPageData{Message: "Open the complete reset link from your email and try again.", Result: true})
			return
		}
		var issued p.Secret
		var expires p.Time
		family := p.ResetFamily
		out, err := b.RedeemRecoveryProof(r.Context(), pre, request)
		if err == nil {
			issued, expires = out.Token, out.ExpiresAt
		}
		if category(err) == "proof_invalid_or_expired" {
			out, proofErr := b.RedeemEnrollmentProof(r.Context(), pre, request)
			err = proofErr
			if err == nil {
				family, issued, expires = p.EnrollmentFamily, out.Token, out.ExpiresAt
			}
		}
		if err != nil {
			code, msg := recoveryFailure(err)
			h.renderRecovery(w, code, "Reset password", "", recoveryPageData{Message: msg, Result: true})
			return
		}
		h.clearCookie(w, p.PreauthenticationFamily)
		h.clearCookie(w, p.ResetFamily)
		h.clearCookie(w, p.EnrollmentFamily)
		if err = h.setCredential(w, family, issued, expires); err != nil {
			h.renderRecovery(w, 503, "Reset password", "", recoveryPageData{Message: "The reset could not start. Ask for a new link.", Result: true})
			return
		}
		Redirect(w, r, "/reset-password")
		return
	}
	token, err := h.readCookie(r, p.ResetFamily)
	if err != nil {
		h.renderRecovery(w, 401, "Reset password", "", recoveryPageData{Message: "This reset has timed out. Ask for a new link.", Result: true})
		return
	}
	values, err := form(w, r, "csrf_token", "new_password", "confirmation", "expected_policy_revision")
	if err != nil {
		h.renderRecovery(w, 400, "Reset password", "", recoveryPageData{Message: "Invalid form. Passwords were cleared.", Retry: true})
		return
	}
	revision, err := strconv.ParseInt(values.Get("expected_policy_revision"), 10, 64)
	if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != values.Get("expected_policy_revision") {
		h.renderRecovery(w, 400, "Reset password", "", recoveryPageData{Message: "Reload the form to review the password requirements.", Retry: true})
		return
	}
	request := p.PasswordCompletion{NewPassword: p.Password(values.Get("new_password")), Confirmation: p.Password(values.Get("confirmation")), ExpectedPolicyRevision: p.Revision(revision), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if passwordTooLong(values.Get("new_password"), values.Get("confirmation")) {
		h.renderRecovery(w, 422, "Reset password", "", recoveryPageData{Message: "Your password must be no more than 64 characters.", Retry: true})
		return
	}
	if !validDTO(request) {
		h.renderRecovery(w, 400, "Reset password", "", recoveryPageData{Message: "Invalid form. Passwords were cleared.", Retry: true})
		return
	}
	out, err := b.CompleteRecovery(r.Context(), token, request)
	if err != nil {
		var safe *accounts.Error
		claimed := errors.As(err, &safe) && safe.OperationID != nil
		// The directory refused the password, and the link goes on: the
		// person chooses another on the same form.
		if claimed && safe.Resumed != nil && h.setCredential(w, p.ResetFamily, safe.Resumed.Token, safe.Resumed.ExpiresAt) == nil {
			h.clearCookie(w, p.AccountFamily)
			if policy, err := b.PasswordPolicy(r.Context(), safe.Resumed.Token); err == nil {
				h.renderRecovery(w, 422, "Reset password", safe.Resumed.CSRFToken, recoveryPageData{Limited: true, Policy: *policy, Message: refusedPassword})
				return
			}
			h.renderRecovery(w, 422, "Reset password", "", recoveryPageData{Message: refusedPassword, Result: true, Retry: true})
			return
		}
		if claimed || category(err) == "authentication_required" {
			h.clearCookie(w, p.ResetFamily)
		}
		if claimed {
			h.clearCookie(w, p.AccountFamily)
		}
		code, msg := recoveryFailure(err)
		if claimed {
			msg = "Your password could not be reset. You stay signed out in every browser. Ask for a new link to try again."
		}
		h.renderRecovery(w, code, "Reset password", "", recoveryPageData{Message: msg, Result: true, Retry: !claimed && category(err) != "authentication_required"})
		return
	}
	h.clearCookie(w, p.ResetFamily)
	h.clearCookie(w, p.AccountFamily)
	status, message := 200, "Your password has been reset. Sign in with your new password."
	if out.State == "uncertain" {
		status, message = 202, "We couldn’t confirm your new password. You are signed out in every browser. Try signing in with it; if it doesn’t work, ask for a new link."
	}
	h.renderRecovery(w, status, "Reset password", "", recoveryPageData{Message: message, Done: true})
}

// linkStatus answers the link page's background check with the message to
// show, or nothing while the link works or the check fails. It never uses
// the link: only Continue does, so mail scanners cannot spend it.
func (h *Handler) linkStatus(w http.ResponseWriter, r *http.Request, b Commands) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	pre, err := h.readCookie(r, p.PreauthenticationFamily)
	if err != nil {
		return
	}
	values, err := form(w, r, "csrf_token", "token")
	if err != nil {
		return
	}
	out, err := b.LinkStatus(r.Context(), pre, p.LimitedProof{Token: p.Secret(values.Get("token")), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))})
	if err != nil {
		return
	}
	// A used welcome link: the person may have chosen a password with it,
	// so the page offers Sign in and Forgot password.
	if out.Purpose == "enrollment" {
		w.Header().Set("Link-State", out.State)
	}
	io.WriteString(w, linkMessage(*out))
}

func linkMessage(s p.LinkStatus) string {
	switch s.Purpose + " " + s.State {
	case "recovery valid", "enrollment valid":
		return ""
	case "recovery used":
		return "This reset link has already been used. Ask for a new link if you still need one."
	case "recovery expired":
		return "This reset link has expired. Ask for a new link."
	case "enrollment used":
		return "This link has already been used."
	case "enrollment expired":
		return "This link has expired. Ask your administrator for a new one."
	}
	return "This link no longer works. Use the link in your newest email, or ask for a new link."
}
