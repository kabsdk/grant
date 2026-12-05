package accounthttp

import (
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	p "grant/internal/accountprotocol"
)

// services shows the services people use and lets them request a role for
// themselves or ask to keep one longer. A request is withdrawn on its page.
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
	values, err := form(w, r, "csrf_token", "service_id", "role_id", "duration", "reason")
	if err != nil {
		h.servicesPage(w, r, b, token, 400, "This form is no longer valid. Reload the page and try again.")
		return
	}
	// Browsers send a line break as CRLF but count it as one character.
	reason := strings.TrimSpace(strings.ReplaceAll(values.Get("reason"), "\r\n", "\n"))
	if utf8.RuneCountInString(reason) > p.MaxReason {
		h.servicesPage(w, r, b, token, 400, "Keep the reason under 500 characters.")
		return
	}
	request := p.ServiceRoleRequest{ServiceID: p.ID(values.Get("service_id")), RoleID: p.ID(values.Get("role_id")),
		Duration: values.Get("duration"), Reason: reason, BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	if err := b.RequestServiceRole(r.Context(), token, request); err != nil {
		h.servicesFailure(w, r, b, token, err)
		return
	}
	h.servicesPageThen(w, r, b, token, 200, func(catalog *p.ServiceCatalog) string {
		for _, service := range catalog.Services {
			for _, role := range service.Roles {
				if role.ID == request.RoleID && role.State == "keeping" {
					return "Request sent. Once it is approved, you keep it longer."
				}
			}
		}
		return "Request sent. You get access once it is approved."
	})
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
	h.servicesPageThen(w, r, b, token, status, func(*p.ServiceCatalog) string { return message })
}

// servicesPageThen chooses the page's message once the catalog is read.
func (h *Handler) servicesPageThen(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, status int, say func(*p.ServiceCatalog) string) {
	catalog, err := b.Services(r.Context(), token)
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	data := page{View: "services", Message: say(catalog), Services: shownServices(catalog.Services)}
	if r.Method == "GET" {
		data.Find = findServices(&data.Services, strings.TrimSpace(r.URL.Query().Get("q")))
	} else {
		data.Find = findServices(&data.Services, "")
	}
	if h.framed(w, r, b, token, &data) {
		render(w, status, data)
	}
}

// shownServices are the services the person may ask from, with each last
// day as the page shows it.
func shownServices(services []p.CatalogService) []p.CatalogService {
	out := make([]p.CatalogService, 0, len(services))
	for _, service := range services {
		if !service.CanAsk {
			continue
		}
		service.Roles = append([]p.CatalogRole(nil), service.Roles...)
		for j := range service.Roles {
			role := &service.Roles[j]
			if role.EndsOn != "" {
				role.EndsOn = dayLong(role.EndsOn)
			}
			role.Durations = append([]p.Duration(nil), role.Durations...)
			for k := range role.Durations {
				if role.Durations[k].Ends != "" {
					role.Durations[k].Ends = dayLong(role.Durations[k].Ends)
				}
			}
		}
		out = append(out, service)
	}
	return out
}

// findView is Services' search: what was typed, how many services show, and
// what to say when none does.
type findView struct{ Query, Count, Empty string }

// findServices keeps the services whose name or description contains query,
// with all their roles, and of the others the roles whose does, in any case.
func findServices(services *[]p.CatalogService, query string) *findView {
	total := len(*services)
	v := &findView{Query: query, Count: plural(total, "service", "services")}
	if query == "" {
		return v
	}
	q := strings.ToLower(query)
	has := func(texts ...string) bool {
		for _, text := range texts {
			if strings.Contains(strings.ToLower(text), q) {
				return true
			}
		}
		return false
	}
	var out []p.CatalogService
	for _, service := range *services {
		if !has(service.DisplayName, service.Name, service.Description) {
			var roles []p.CatalogRole
			for _, role := range service.Roles {
				if has(role.DisplayName, role.Name, role.Description) {
					roles = append(roles, role)
				}
			}
			if len(roles) == 0 {
				continue
			}
			service.Roles = roles
		}
		out = append(out, service)
	}
	*services = out
	v.Count = strconv.Itoa(len(out)) + " of " + plural(total, "service", "services")
	if len(out) == 0 {
		v.Empty = "No service or role matches “" + query + "”."
	}
	return v
}
