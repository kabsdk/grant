package accounthttp

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

type enrollmentPageData struct {
	Limited  bool
	Policy   p.PasswordPolicy
	BasePath string
}

// enrollmentOutcome offers one next step: back to the form when the person
// can try again (retryPath), otherwise sign in.
func enrollmentOutcome(w http.ResponseWriter, status int, message, retryPath string) {
	next := resultPage{Message: message, NextURL: "/login", NextLabel: "Sign in"}
	if retryPath != "" {
		next.NextURL, next.NextLabel = retryPath, "Try again"
	}
	accountResult(w, status, setYourPassword, next)
}

// setYourPassword titles the pages a welcome link opens, as the welcome
// email's subject says.
const setYourPassword = "Set your password"

// enrollmentScript moves the token from the link into the form, then asks
// whether the link still works, so a used or expired one is explained at
// once (linkStatus).
const enrollmentScript = `"use strict"; (() => { window.addEventListener("hashchange", () => window.location.reload()); const fragment=window.location.hash; window.history.replaceState(null,"","/enroll"); const match=/^#token=([A-Za-z0-9_-]{43})$/.exec(fragment); const field=document.getElementById("enrollment-token"); if (!field || !match) { return; } field.value=match[1];
fetch("/reset-password/status", {method: "POST", body: new URLSearchParams(new FormData(field.form))}).then((r) => r.ok ? r.text().then((message) => [message, r.headers.get("Link-State")]) : ["", ""]).then(([message, state]) => { if (!message) { return; } const status=document.getElementById("link-status"); status.textContent=message; status.hidden=false; document.getElementById("link-continue").hidden=true; if (state === "used") { document.getElementById("link-used").hidden=false; } }).catch(() => {}); })();`

func enrollmentFailure(err error) (int, string) {
	switch category(err) {
	case "proof_invalid_or_expired":
		return 400, "This link doesn't work any more: it was used, or it expired. Sign in, or use Forgot password; if you never chose a password, ask your administrator for a new link."
	case "authentication_required":
		return 401, "This page timed out. Ask your administrator for a new link."
	case "state_changed":
		return 409, "Your account or the password rules changed. Reload the page to see the current form."
	case "invalid_request":
		return 400, "This form is no longer valid. Reload the page and try again."
	default:
		return failure(err)
	}
}

// linkGone answers a welcome link that no longer works: the person may have
// chosen a password with it already.
func linkGone(w http.ResponseWriter, status int, message string) {
	accountResult(w, status, setYourPassword, resultPage{Message: message, NextURL: "/login", NextLabel: "Sign in", OtherURL: "/forgot-password", OtherLabel: "Forgot password"})
}

func (h *Handler) enrollment(w http.ResponseWriter, r *http.Request, b Commands) {
	basePath := "/enroll"
	if strings.HasPrefix(r.URL.Path, "/reset-password") {
		basePath = "/reset-password"
	}
	if r.URL.Path == "/enroll/confirmation.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, enrollmentScript)
		return
	}
	if r.Method == "GET" {
		data := struct {
			Limited bool
			CSRF    p.Secret
			Expires p.Time
			Policy  p.PasswordPolicy
		}{}
		if token, err := h.readCookie(r, p.EnrollmentFamily); err == nil {
			c, err := b.Context(r.Context(), token, []p.Family{p.EnrollmentFamily})
			if err != nil && category(err) != "authentication_required" {
				code, msg := enrollmentFailure(err)
				accountResult(w, code, setYourPassword, resultPage{Message: msg, NextURL: "/enroll", NextLabel: "Back"})
				return
			}
			if err == nil {
				data.Limited, data.CSRF, data.Expires = true, c.CSRFToken, c.ExpiresAt
				policy, err := b.PasswordPolicy(r.Context(), token)
				if err != nil {
					code, msg := enrollmentFailure(err)
					accountResult(w, code, setYourPassword, resultPage{Message: msg, NextURL: "/enroll", NextLabel: "Back"})
					return
				}
				data.Policy = *policy
			} else {
				h.clearCookie(w, p.EnrollmentFamily)
			}
		}
		if !data.Limited {
			var c *p.Context
			if token, err := h.readCookie(r, p.PreauthenticationFamily); err == nil {
				c, err = b.Context(r.Context(), token, []p.Family{p.PreauthenticationFamily})
				if err != nil && category(err) != "authentication_required" {
					code, msg := enrollmentFailure(err)
					accountResult(w, code, setYourPassword, resultPage{Message: msg, NextURL: "/enroll", NextLabel: "Back"})
					return
				}
			}
			if c == nil {
				ip, _ := ClientIP(r, h.config)
				address := p.ClientIP(ip.String())
				issued, err := b.CreatePreauthentication(r.Context(), p.PreauthRequest{Origin: h.config.Origin, ClientIP: &address})
				if err != nil {
					code, msg := enrollmentFailure(err)
					accountResult(w, code, setYourPassword, resultPage{Message: msg, NextURL: "/enroll", NextLabel: "Back"})
					return
				}
				if h.setCredential(w, p.PreauthenticationFamily, issued.Token, issued.ExpiresAt) != nil {
					accountResult(w, 503, setYourPassword, resultPage{Message: "My account is temporarily unavailable. Try again later.", NextURL: "/enroll", NextLabel: "Back"})
					return
				}
				c = &p.Context{CSRFToken: issued.CSRFToken}
			}
			data.CSRF = c.CSRFToken
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		renderPortalPage(w, 200, "account-enrollment", setYourPassword, data.CSRF, enrollmentPageData{Limited: data.Limited, Policy: data.Policy, BasePath: basePath})
		return
	}
	if r.URL.Path == "/enroll/prove" {
		pre, err := h.readCookie(r, p.PreauthenticationFamily)
		if err != nil {
			accountResult(w, 401, setYourPassword, resultPage{Message: "Open the link in your welcome email again.", NextURL: "/enroll", NextLabel: "Back"})
			return
		}
		values, err := form(w, r, "csrf_token", "token")
		if err != nil {
			accountResult(w, 400, setYourPassword, resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/enroll", NextLabel: "Back"})
			return
		}
		request := p.LimitedProof{Token: p.Secret(values.Get("token")), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
		if !validDTO(request) {
			accountResult(w, 400, setYourPassword, resultPage{Message: "Open the complete link from your welcome email.", NextURL: "/enroll", NextLabel: "Back"})
			return
		}
		out, err := b.RedeemEnrollmentProof(r.Context(), pre, request)
		if category(err) == "proof_invalid_or_expired" {
			code, msg := enrollmentFailure(err)
			linkGone(w, code, msg)
			return
		}
		if err != nil {
			code, msg := enrollmentFailure(err)
			accountResult(w, code, setYourPassword, resultPage{Message: msg, NextURL: "/enroll", NextLabel: "Back"})
			return
		}
		h.clearCookie(w, p.PreauthenticationFamily)
		if h.setCredential(w, p.EnrollmentFamily, out.Token, out.ExpiresAt) != nil {
			accountResult(w, 503, setYourPassword, resultPage{Message: "My account is temporarily unavailable. Try again later.", NextURL: "/enroll", NextLabel: "Back"})
			return
		}
		Redirect(w, r, "/enroll")
		return
	}
	token, err := h.readCookie(r, p.EnrollmentFamily)
	if err != nil {
		accountResult(w, 401, setYourPassword, resultPage{Message: "This page timed out. Ask your administrator for a new link.", NextURL: "/enroll", NextLabel: "Back"})
		return
	}
	values, err := form(w, r, "csrf_token", "new_password", "confirmation", "expected_policy_revision")
	if err != nil {
		accountResult(w, 400, setYourPassword, resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/enroll", NextLabel: "Back"})
		return
	}
	revision, err := strconv.ParseInt(values.Get("expected_policy_revision"), 10, 64)
	if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != values.Get("expected_policy_revision") {
		accountResult(w, 400, setYourPassword, resultPage{Message: "The password requirements changed. Reload the form and try again.", NextURL: "/enroll", NextLabel: "Back"})
		return
	}
	request := p.PasswordCompletion{NewPassword: p.Password(values.Get("new_password")), Confirmation: p.Password(values.Get("confirmation")), ExpectedPolicyRevision: p.Revision(revision), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if passwordTooLong(values.Get("new_password"), values.Get("confirmation")) {
		enrollmentOutcome(w, 422, "Your password must be no more than 64 characters.", basePath)
		return
	}
	if !validDTO(request) {
		accountResult(w, 400, setYourPassword, resultPage{Message: "Check the password fields and try again. Passwords were cleared.", NextURL: "/enroll", NextLabel: "Back"})
		return
	}
	op, err := b.CompleteEnrollment(r.Context(), token, request)
	if err != nil {
		var safe *accounts.Error
		if errors.As(err, &safe) && safe.OperationID != nil && safe.Resumed != nil && h.setCredential(w, p.EnrollmentFamily, safe.Resumed.Token, safe.Resumed.ExpiresAt) == nil {
			// The directory refused the password, and the link goes on.
			h.clearCookie(w, p.AccountFamily)
			enrollmentOutcome(w, statusOf(err), refusedPassword, basePath)
			return
		}
		if errors.As(err, &safe) && safe.OperationID != nil {
			h.clearCookie(w, p.EnrollmentFamily)
			h.clearCookie(w, p.AccountFamily)
			enrollmentOutcome(w, statusOf(err), "Your password could not be set. Contact your administrator for help and a new link.", "")
			return
		}
		if category(err) == "authentication_required" {
			h.clearCookie(w, p.EnrollmentFamily)
		}
		code, msg := enrollmentFailure(err)
		// The same page finishes an administrator's handed reset link,
		// which confirms no address, so it doesn't say the address is.
		enrollmentOutcome(w, code, msg+" Try again.", basePath)
		return
	}
	h.clearCookie(w, p.EnrollmentFamily)
	h.clearCookie(w, p.AccountFamily)
	status, message := 200, "Your password is saved. You can now sign in."
	if op.State == "uncertain" {
		status, message = 202, "We couldn’t confirm your new password. Try signing in with it; if it doesn’t work, ask your administrator for a new link. You are signed out in every browser."
	}
	enrollmentOutcome(w, status, message, "")
}
