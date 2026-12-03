package accounthttp

import (
	"net/http"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

func (h *Handler) emailChange(w http.ResponseWriter, r *http.Request, backend Commands) {
	if r.URL.Path == "/email/cancel-link" {
		h.cancelEmailLink(w, r, backend)
		return
	}
	token, err := h.readCookie(r, p.AccountFamily)
	if err != nil {
		h.accountError(w, r, &accounts.Error{Code: "authentication_required"})
		return
	}
	names := []string{"csrf_token"}
	activation := r.URL.Path == "/email/change/activate"
	mutation := r.URL.Path == "/email/change/resend" || r.URL.Path == "/email/change/cancel"
	if activation || mutation {
		names = append(names, "request_id")
	} else {
		names = append(names, "proposed_email")
	}
	if !mutation && !activation {
		names = append(names, "current_password")
	}
	values, e := form(w, r, names...)
	if e != nil {
		accountResult(w, 400, "Email change", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	browser := h.browserContext(r, p.Secret(values.Get("csrf_token")))
	if !validDTO(browser) {
		accountResult(w, 400, "Email change", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	id := p.ID(values.Get("request_id"))
	if (activation || mutation) && !p.ValidID(string(id)) {
		accountResult(w, 400, "Email change", resultPage{Message: "This action is no longer available. Reload the page and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	if mutation || activation {
		request := p.EmptyMutation{BrowserContext: browser}
		if !validDTO(request) {
			accountResult(w, 400, "Email change", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account/email", NextLabel: "Back"})
			return
		}
		switch r.URL.Path {
		case "/email/change/activate":
			_, err = backend.ActivateEmailChange(r.Context(), token, id, request)
			h.emailResult(w, r, backend, token, true, err)
			return
		case "/email/change/resend":
			_, err = backend.ResendEmailChange(r.Context(), token, id, request)
		default:
			_, err = backend.CancelEmailChange(r.Context(), token, id, request)
		}
		if err != nil {
			h.emailFailure(w, r, backend, token, err)
			return
		}
		message := "Your confirmation email is being sent. Check your new inbox. Use the newest link to continue."
		if r.URL.Path == "/email/change/cancel" {
			message = "Email change cancelled. Your current email is unchanged."
		}
		h.accountPage(w, r, backend, token, 200, message, nil, false)
		return
	}
	request := p.EmailChangeRequest{ProposedEmail: p.Email(values.Get("proposed_email")), CurrentPassword: p.Password(values.Get("current_password")), BrowserContext: browser}
	if !validDTO(request) {
		accountResult(w, 400, "Email change", resultPage{Message: "Enter a valid new email address and your current password.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	_, err = backend.RequestEmailChange(r.Context(), token, request)
	h.emailResult(w, r, backend, token, false, err)
}

func (h *Handler) emailFailure(w http.ResponseWriter, r *http.Request, backend Commands, token p.Secret, err error) {
	if category(err) == "authentication_required" {
		h.accountError(w, r, err)
		return
	}
	status, message := failure(err)
	if category(err) == "invalid_request" {
		message = "Enter a valid new email address different from your current address."
	}
	if category(err) == "state_changed" {
		message = "This email change was updated or expired. Review it and start again if needed."
	}
	h.accountPage(w, r, backend, token, status, message, nil, false)
}

func (h *Handler) emailResult(w http.ResponseWriter, r *http.Request, backend Commands, token p.Secret, activation bool, err error) {
	if err != nil {
		h.emailFailure(w, r, backend, token, err)
		return
	}
	if activation {
		h.clearCookie(w, p.AccountFamily)
		h.clearCookie(w, p.PreauthenticationFamily)
		accountResult(w, 200, "Email saved", resultPage{Message: "Your new email address is saved and verified. You are signed out of Grant in all browsers. Sign in again to view your account.", NextURL: "/login", NextLabel: "Sign in"})
		return
	}
	h.accountPage(w, r, backend, token, 200, "We are sending two confirmation emails: one to your new address and one to your current address. Open both links, then return here to save the change. Your current email is unchanged until then.", nil, false)
}

func (h *Handler) cancelEmailLink(w http.ResponseWriter, r *http.Request, backend Commands) {
	if r.Method == "GET" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		token, err := h.readCookie(r, p.PreauthenticationFamily)
		var data *p.Context
		if err == nil {
			data, err = backend.Context(r.Context(), token, []p.Family{p.PreauthenticationFamily})
			if err != nil && category(err) != "authentication_required" {
				h.accountError(w, r, err)
				return
			}
		}
		if data == nil {
			ip, _ := ClientIP(r, h.config)
			address := p.ClientIP(ip.String())
			issued, e := backend.CreatePreauthentication(r.Context(), p.PreauthRequest{Origin: h.config.Origin, ClientIP: &address})
			if e != nil {
				status, message := failure(e)
				accountResult(w, status, "Email change", resultPage{Message: message, NextURL: "/account/email", NextLabel: "Back"})
				return
			}
			if h.setCredential(w, p.PreauthenticationFamily, issued.Token, issued.ExpiresAt) != nil {
				accountResult(w, 503, "Email change", resultPage{Message: "My account is temporarily unavailable. Try again later.", NextURL: "/account/email", NextLabel: "Back"})
				return
			}
			data = &p.Context{CSRFToken: issued.CSRFToken}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		renderPortalPage(w, 200, "email-cancellation", "Approve email change", data.CSRFToken, nil)
		return
	}
	values, err := form(w, r, "token", "csrf_token", "decision")
	decision := values.Get("decision")
	if err != nil || decision != "confirm" && decision != "cancel" {
		accountResult(w, 400, "Email change", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	token, err := h.readCookie(r, p.PreauthenticationFamily)
	if err != nil {
		accountResult(w, 401, "Email change", resultPage{Message: "Reload this page from the link in your email and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	request := p.LimitedProof{Token: p.Secret(values.Get("token")), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if !validDTO(request) {
		accountResult(w, 400, "Email change", resultPage{Message: "Open the complete link from your email and try again.", NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	if decision == "confirm" {
		err = backend.ConfirmEmailFromLink(r.Context(), token, request)
	} else {
		err = backend.CancelEmailFromLink(r.Context(), token, request)
	}
	if err != nil {
		status, message := failure(err)
		if category(err) == "state_changed" {
			message = "This email change is already closed or expired."
		}
		accountResult(w, status, "Email change", resultPage{Message: message, NextURL: "/account/email", NextLabel: "Back"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if decision == "confirm" {
		accountResult(w, 200, "Email change approved", resultPage{Message: "You approved the change from this address. Once the new address is confirmed too, the change can be saved from My account.", NextURL: "/login", NextLabel: "Sign in"})
		return
	}
	accountResult(w, 200, "Email change cancelled", resultPage{Message: "The email change was cancelled. Your current email is unchanged.", NextURL: "/login", NextLabel: "Sign in"})
}
