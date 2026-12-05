package accounthttp

import (
	"net/http"

	p "grant/internal/accountprotocol"
)

type resultPage struct {
	Message, NextURL, NextLabel, OtherURL, OtherLabel string
}

func renderPortalPage(w http.ResponseWriter, status int, name, title string, csrf p.Secret, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	formPage.ExecuteTemplate(w, name, accountPageFrame{Title: title, Organization: organizationOf(w), SelfService: true, CSRF: csrf, Data: data, Theme: themeOf(w)})
}

func accountResult(w http.ResponseWriter, status int, title string, data resultPage) {
	renderPortalPage(w, status, "account-result", title, "", data)
}

func mailMessage(state string) string {
	switch state {
	case "accepted":
		return "Check your inbox and spam folder for the confirmation email."
	case "retrying":
		return "We’re having trouble sending the confirmation email. We’ll try again shortly."
	case "failed":
		return "We couldn’t send the confirmation email. Send another email, or contact your administrator for help."
	case "cancelled":
		return "This confirmation email was cancelled. Send another email to continue."
	case "expired":
		return "The confirmation link expired. Send another email to continue."
	default:
		return "Your confirmation email is being sent. Check your inbox shortly."
	}
}

func passwordMessage(op *p.PasswordOperation) (string, bool) {
	if op == nil {
		return "", false
	}
	switch op.State {
	case "succeeded":
		return "Your last password update completed. Use your new password the next time it is needed.", false
	case "rejected":
		if op.Failure == "directory_unavailable" {
			return "Not changed: My account couldn't reach the directory. Try again.", false
		}
		return refusedPassword, false
	case "claimed", "writing":
		return "Your password update is still running. Wait a moment before trying another change.", true
	case "uncertain", "resolved":
		return "We couldn’t confirm your last password update. If your new password doesn’t work, change it again or use Forgot password.", false
	default:
		return "", false
	}
}
