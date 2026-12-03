package httpapi

import (
	"net/http"

	"grant/internal/application"
)

// targetInput names a group or role. Clients never send internal UIDs.
type targetInput struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

func targetsIn(values []targetInput) []application.Target {
	out := make([]application.Target, 0, len(values))
	for _, value := range values {
		out = append(out, application.Target{Type: value.Type, Name: value.Name})
	}
	return out
}

type delegationCreateBody struct {
	Type        string        `json:"type"`
	Domain      string        `json:"domain"`
	Role        string        `json:"role"`
	Actions     []string      `json:"actions"`
	Targets     []targetInput `json:"targets,omitempty"`
	Description string        `json:"description"`
}

type delegationJSON struct {
	Type string `json:"type"`
	application.Delegation
}

func (a *API) createDelegation(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body delegationCreateBody
	if !decodeJSON(w, r, jsonMediaType, &body) || !requireResourceType(w, r, body.Type, "delegation") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	value, err := a.app.CreateDelegation(r.Context(), application.CreateDelegation{
		Domain: body.Domain, Role: body.Role, Actions: body.Actions, Targets: targetsIn(body.Targets), Description: body.Description,
		IdempotencyKey: key, RequestHash: requestHash(body),
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/delegations/"+value.ID)
	writeJSON(w, http.StatusCreated, delegationJSON{"delegation", value})
}

func (a *API) getDelegation(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	value, err := a.app.GetDelegation(r.Context(), r.PathValue("delegation"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, delegationJSON{"delegation", value})
}

// endDelegation ends a delegation. It stays readable, with ended_at set.
func (a *API) endDelegation(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	if _, err := a.app.EndDelegation(r.Context(), r.PathValue("delegation")); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// impact previews who loses what if one user, group, role, or domain were
// disabled or retired: exactly one of those query parameters names it.
func (a *API) impact(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	kind, name := "", ""
	for key, values := range query {
		if kind != "" || len(values) != 1 || (key != "user" && key != "group" && key != "role" && key != "domain") {
			writeProblem(w, r, http.StatusBadRequest, "invalid-query", "Invalid query", "Give exactly one of user, group, role, or domain.", nil)
			return
		}
		kind, name = key, values[0]
	}
	if kind == "" {
		writeProblem(w, r, http.StatusBadRequest, "invalid-query", "Invalid query", "Give exactly one of user, group, role, or domain.", nil)
		return
	}
	value, err := a.app.PreviewImpact(r.Context(), kind, name)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, value)
}
