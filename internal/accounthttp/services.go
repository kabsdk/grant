package accounthttp

import (
	"net/http"

	p "grant/internal/accountprotocol"
)

// services shows the services people use and lets them request a role for
// themselves, or withdraw their own pending request.
func (h *Handler) services(w http.ResponseWriter, r *http.Request, b Commands) {
	token, err := h.readCookie(r, p.AccountFamily)
	if err != nil {
		h.clearCookie(w, p.AccountFamily)
		Redirect(w, r, "/login")
		return
	}
	if r.Method == "GET" {
		h.servicesPage(w, r, b, token, 200, "")
		return
	}
	if r.URL.Path == "/account/services/request" {
		values, err := form(w, r, "csrf_token", "service_id", "role_id")
		if err != nil {
			h.servicesPage(w, r, b, token, 400, "This form is no longer valid. Reload the page and try again.")
			return
		}
		request := p.ServiceRoleRequest{ServiceID: p.ID(values.Get("service_id")), RoleID: p.ID(values.Get("role_id")),
			BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
		if err := b.RequestServiceRole(r.Context(), token, request); err != nil {
			h.servicesFailure(w, r, b, token, err)
			return
		}
		h.servicesPage(w, r, b, token, 200, "Request sent. You get access once it is approved.")
		return
	}
	values, err := form(w, r, "csrf_token", "request_id")
	if err != nil {
		h.servicesPage(w, r, b, token, 400, "This form is no longer valid. Reload the page and try again.")
		return
	}
	request := p.EmptyMutation{BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if err := b.WithdrawServiceRequest(r.Context(), token, p.ID(values.Get("request_id")), request); err != nil {
		h.servicesFailure(w, r, b, token, err)
		return
	}
	h.servicesPage(w, r, b, token, 200, "Request withdrawn.")
}

func (h *Handler) servicesFailure(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, err error) {
	switch category(err) {
	case "authentication_required":
		h.accountError(w, r, err)
	case "not_found":
		h.servicesPage(w, r, b, token, 404, "That role is no longer offered here.")
	case "state_changed":
		h.servicesPage(w, r, b, token, 409, "This changed in the meantime. You may already have the role, or a request may already be waiting.")
	case "invalid_request":
		h.servicesPage(w, r, b, token, 400, "This form is no longer valid. Reload the page and try again.")
	default:
		status, message := failure(err)
		h.servicesPage(w, r, b, token, status, message)
	}
}

func (h *Handler) servicesPage(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, status int, message string) {
	catalog, err := b.Services(r.Context(), token)
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	data, err := b.Context(r.Context(), token, []p.Family{p.AccountFamily})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	if h.setCredential(w, p.AccountFamily, token, data.ExpiresAt) != nil {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	render(w, status, page{View: "services", Message: message, Username: string(catalog.Username), CSRF: data.CSRFToken, Services: catalog.Services, Requests: catalog.Requests})
}
