package httpapi

import (
	"net/http"

	"grant/internal/application"
)

type createDomainBody struct {
	Type        string `json:"type"`
	Parent      string `json:"parent"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	// Owners are usernames. Without any, the owners above run the domain.
	Owners []string `json:"owners,omitempty"`
}

// domainPatch retires (status "retired") or restores (status "active") a
// domain. RetireContents also retires everything still inside; without it,
// only an empty domain can be retired.
type domainPatch struct {
	DisplayName    optionalString `json:"display_name"`
	Description    optionalString `json:"description"`
	Status         optionalString `json:"status"`
	RetireContents bool           `json:"retire_contents"`
}

func (a *API) listDomains(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	values, err := a.app.ListDomains(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": values})
}

func (a *API) createDomain(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body createDomainBody
	if !decodeJSON(w, r, jsonMediaType, &body) || !requireResourceType(w, r, body.Type, "domain") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	value, err := a.app.CreateDomain(r.Context(), application.CreateDomain{
		Parent: body.Parent, Name: body.Name, DisplayName: body.DisplayName, Description: body.Description,
		Owners: body.Owners, IdempotencyKey: key, RequestHash: requestHash(body),
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/domains/"+escapedCatalogPath(value.Path))
	w.Header().Set("ETag", etag("domain", value.Revision))
	writeJSON(w, http.StatusCreated, value)
}

func (a *API) getDomain(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	detail, err := a.app.GetDomainDetail(r.Context(), r.PathValue("domain"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if conditionalNotModified(w, r, etag("domain", detail.Domain.Revision)) {
		return
	}
	delegations := make([]delegationJSON, len(detail.Delegations))
	for i, delegation := range detail.Delegations {
		delegations[i] = delegationJSON{"delegation", delegation}
	}
	writeJSON(w, http.StatusOK, struct {
		application.DomainDetail
		Delegations []delegationJSON `json:"delegations"`
	}{detail, delegations})
}

func (a *API) patchDomain(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := requireIfMatch(w, r, "domain")
	if !ok {
		return
	}
	var body domainPatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) ||
		!rejectNulls(w, r, map[string]nullable{"status": body.Status, "display_name": body.DisplayName, "description": body.Description}) {
		return
	}
	shown := body.DisplayName.Present || body.Description.Present
	if body.Status.Present == shown {
		writeProblem(w, r, http.StatusUnprocessableEntity, "invalid-field", "Request validation failed",
			"Send status, or display_name and description, but not both.",
			[]fieldProblem{{Code: "required", Pointer: "/status", Detail: "Change the status on its own."}})
		return
	}
	var value application.Domain
	var err error
	if shown {
		var current application.Domain
		if current, err = a.app.FindDomainByPath(r.Context(), r.PathValue("domain")); err == nil {
			patch := application.DomainPatch{ID: current.ID, DisplayName: current.DisplayName, Description: current.Description, ExpectedRevision: revision}
			if body.DisplayName.Present {
				patch.DisplayName = body.DisplayName.Value
			}
			if body.Description.Present {
				patch.Description = body.Description.Value
			}
			value, err = a.app.PatchDomain(r.Context(), patch)
		}
	} else {
		value, err = a.app.SetDomainStatus(r.Context(), application.DomainStatus{
			Path: r.PathValue("domain"), Status: body.Status.Value, RetireContents: body.RetireContents, ExpectedRevision: revision,
		})
	}
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag("domain", value.Revision))
	writeJSON(w, http.StatusOK, value)
}

func (a *API) listOwnedDomains(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	detail, err := a.app.GetUserDetailByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	paths := make([]string, 0, len(detail.Owns))
	for _, domain := range detail.Owns {
		paths = append(paths, domain.Path)
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": paths})
}

func (a *API) putOwnedDomain(w http.ResponseWriter, r *http.Request)    { a.ownedDomain(w, r, true) }
func (a *API) deleteOwnedDomain(w http.ResponseWriter, r *http.Request) { a.ownedDomain(w, r, false) }

// ownedDomain makes a user an owner of a domain, or ends it. The root domain
// is the empty path.
func (a *API) ownedDomain(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	var changed bool
	var err error
	if add {
		changed, err = a.app.AddDomainOwner(r.Context(), r.PathValue("domain"), r.PathValue("username"))
	} else {
		changed, err = a.app.RemoveDomainOwner(r.Context(), r.PathValue("domain"), r.PathValue("username"))
	}
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if add && changed {
		w.Header().Set("Location", r.URL.Path)
		w.WriteHeader(http.StatusCreated)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
