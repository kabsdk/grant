package accounthttp

import (
	"errors"
	"net/http"
	"strconv"
	"unicode/utf8"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

func passwordOutcome(w http.ResponseWriter, status int, message string) {
	accountResult(w, status, "Password change", resultPage{Message: message, NextURL: "/login", NextLabel: "Sign in", OtherURL: "/account/password", OtherLabel: "Review my password"})
}

func (h *Handler) passwordChange(w http.ResponseWriter, r *http.Request, b Commands) {
	token, err := h.readCookie(r, p.AccountFamily)
	if err != nil {
		h.accountError(w, r, &accounts.Error{Code: "authentication_required"})
		return
	}
	values, err := form(w, r, "csrf_token", "expected_policy_revision", "current_password", "new_password", "confirmation")
	if err != nil {
		accountResult(w, 400, "Password change", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account/password", NextLabel: "Back"})
		return
	}
	revision, err := strconv.ParseInt(values.Get("expected_policy_revision"), 10, 64)
	if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != values.Get("expected_policy_revision") {
		accountResult(w, 400, "Password change", resultPage{Message: "The password requirements changed. Reload the form and try again.", NextURL: "/account/password", NextLabel: "Back"})
		return
	}
	request := p.PasswordChange{CurrentPassword: p.Password(values.Get("current_password")), NewPassword: p.Password(values.Get("new_password")), Confirmation: p.Password(values.Get("confirmation")), ExpectedPolicyRevision: p.Revision(revision), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if passwordTooLong(values.Get("new_password"), values.Get("confirmation")) {
		passwordOutcome(w, 422, "Your password must be no more than 64 characters. Return to the password form to try again.")
		return
	}
	if !validDTO(request) {
		passwordOutcome(w, 400, "Enter your current password and matching new passwords. Passwords were cleared; return to the password form to try again.")
		return
	}
	out, err := b.ChangePassword(r.Context(), token, request)
	if err != nil {
		var safe *accounts.Error
		if errors.As(err, &safe) {
			if safe.OperationID != nil {
				h.clearCookie(w, p.AccountFamily)
				message := "Not changed: it may be one you used before. Sign in again to choose another."
				if safe.Code != "password_policy_rejected" {
					message = "Not changed: My account couldn't reach the directory. You are signed out in every browser; sign in again to try again."
				}
				passwordOutcome(w, statusOf(err), message)
				return
			}
			message := "Password change could not start. Return to My account and reload the form."
			if safe.Code == "authentication_failed" {
				message = "Your current password was not accepted. Your password is unchanged and you are still signed in."
			}
			if safe.Code == "password_policy_rejected" {
				message = "The new passwords must match and meet the password requirements. Avoid common passwords. You are still signed in."
			}
			if safe.Code == "password_too_long" {
				message = "Your password must be no more than 64 characters. You are still signed in."
			}
			if safe.Code == "operation_in_progress" {
				message = "Another password change is still running. Wait a moment and try again. You are still signed in."
			}
			passwordOutcome(w, statusOf(err), message)
			return
		}
		passwordOutcome(w, 503, "We couldn’t confirm your new password. You are signed out in every browser. Try signing in with the new password; if it doesn’t work, use your old one, or Forgot password.")
		return
	}
	h.clearCookie(w, p.AccountFamily)
	h.clearCookie(w, p.PreauthenticationFamily)
	message := "Your password changed. You are signed out in every browser. Sign in again using your usual sign-in method."
	status := 200
	if out.State == "uncertain" {
		status = 202
		message = "We couldn’t confirm your new password. You are signed out in every browser. Try signing in with the new password; if it doesn’t work, use your old one, or Forgot password."
	}
	passwordOutcome(w, status, message)
}

func passwordTooLong(password, confirmation string) bool {
	return utf8.RuneCountInString(password) > 64 || utf8.RuneCountInString(confirmation) > 64
}
