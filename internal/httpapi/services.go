package httpapi

import (
	"net/http"
	"time"

	"grant/internal/application"
	"grant/internal/services"
)

type serviceJSON struct {
	Type        string    `json:"type"`
	UID         string    `json:"uid"`
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description"`
	URL         string    `json:"url"`
	Status      string    `json:"status"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Roles       []string  `json:"roles"`
	Audience    []string  `json:"audience"`
}

func serviceOut(v services.Service) serviceJSON {
	roles, audience := v.Roles, v.Audience
	if roles == nil {
		roles = []string{}
	}
	if audience == nil {
		audience = []string{}
	}
	return serviceJSON{"service", v.ID, v.Name, v.Domain, v.DisplayName, v.Description, v.URL, v.Status, v.Revision,
		v.CreatedAt, v.UpdatedAt, roles, audience}
}

type createServiceBody struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Domain      string `json:"domain"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	URL         string `json:"url"`
}

type servicePatch struct {
	DisplayName optionalString `json:"display_name"`
	Description optionalString `json:"description"`
	URL         optionalString `json:"url"`
	Status      optionalString `json:"status"`
	Domain      optionalString `json:"domain"`
}

func (body servicePatch) nullable() map[string]nullable {
	return map[string]nullable{"display_name": body.DisplayName, "description": body.Description, "url": body.URL,
		"status": body.Status, "domain": body.Domain}
}

func (a *API) listServices(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "services")
	if !ok {
		return
	}
	result, err := a.app.ListServicesPage(r.Context(), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]serviceJSON, 0, len(result.Values))
	last := ""
	for _, value := range result.Values {
		values = append(values, serviceOut(value))
		last = value.Name
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": values, "next_page_token": nextPageToken(result.HasMore, last, "services")})
}

func (a *API) createService(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body createServiceBody
	if !decodeJSON(w, r, jsonMediaType, &body) {
		return
	}
	if !requireResourceType(w, r, body.Type, "service") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	v, err := a.app.CreateService(r.Context(), application.CreateService{Name: body.Name, Domain: body.Domain, DisplayName: body.DisplayName,
		Description: body.Description, URL: body.URL, IdempotencyKey: key, RequestHash: requestHash(body)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/services/"+escapedCatalogPath(v.Name))
	w.Header().Set("ETag", etag("service", v.Revision))
	writeJSON(w, http.StatusCreated, serviceOut(v))
}

func (a *API) getService(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	v, err := a.app.FindServiceByName(r.Context(), r.PathValue("service"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if conditionalNotModified(w, r, etag("service", v.Revision)) {
		return
	}
	writeJSON(w, http.StatusOK, serviceOut(v))
}

func (a *API) patchService(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := requireIfMatch(w, r, "service")
	if !ok {
		return
	}
	var body servicePatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) || !rejectNulls(w, r, body.nullable()) {
		return
	}
	v, err := a.app.PatchService(r.Context(), application.ServicePatch{Name: r.PathValue("service"), DisplayName: value(body.DisplayName),
		Description: value(body.Description), URL: value(body.URL), Status: value(body.Status), Domain: value(body.Domain),
		ExpectedRevision: revision})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag("service", v.Revision))
	writeJSON(w, http.StatusOK, serviceOut(v))
}

func (a *API) putServiceRole(w http.ResponseWriter, r *http.Request)    { a.serviceRole(w, r, true) }
func (a *API) deleteServiceRole(w http.ResponseWriter, r *http.Request) { a.serviceRole(w, r, false) }
func (a *API) serviceRole(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.ServiceRoleCommand{ServiceName: r.PathValue("service"), RoleName: r.PathValue("role")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AddServiceRole(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveServiceRole(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) putServiceAudience(w http.ResponseWriter, r *http.Request) {
	a.serviceAudience(w, r, true)
}
func (a *API) deleteServiceAudience(w http.ResponseWriter, r *http.Request) {
	a.serviceAudience(w, r, false)
}
func (a *API) serviceAudience(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.ServiceAudienceCommand{ServiceName: r.PathValue("service"), GroupName: r.PathValue("group")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AddServiceAudience(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveServiceAudience(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) serviceHistory(w http.ResponseWriter, r *http.Request) {
	service, err := a.app.FindServiceByName(r.Context(), r.PathValue("service"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "service", service.ID)
}
