package httpapi

import (
	"net/http"

	"grant/internal/application"
)

type historyEventJSON struct {
	Type string `json:"type"`
	application.HistoryEvent
}

func historyOut(events []application.HistoryEvent) []historyEventJSON {
	out := make([]historyEventJSON, 0, len(events))
	for _, event := range events {
		out = append(out, historyEventJSON{Type: "audit_event", HistoryEvent: event})
	}
	return out
}

func (a *API) writeEntityHistory(w http.ResponseWriter, r *http.Request, entityType, entityID string) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	result, err := a.app.ListEntityHistoryPage(r.Context(), entityType, entityID, page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	last := ""
	if len(result.Values) > 0 {
		last = result.Values[len(result.Values)-1].UID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"history": historyOut(result.Values), "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path),
	})
}

func (a *API) userHistory(w http.ResponseWriter, r *http.Request) {
	user, err := a.app.FindUserByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "user", user.ID)
}

func (a *API) groupHistory(w http.ResponseWriter, r *http.Request) {
	group, err := a.app.FindGroupByName(r.Context(), r.PathValue("group"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "group", group.ID)
}

func (a *API) roleHistory(w http.ResponseWriter, r *http.Request) {
	role, err := a.app.FindRoleByName(r.Context(), r.PathValue("role"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "role", role.ID)
}

func (a *API) delegationHistory(w http.ResponseWriter, r *http.Request) {
	delegation, err := a.app.GetDelegation(r.Context(), r.PathValue("delegation"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "delegation", delegation.ID)
}

func (a *API) accessRequestHistory(w http.ResponseWriter, r *http.Request) {
	request, err := a.app.FindAccessRequest(r.Context(), r.PathValue("request_id"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	a.writeEntityHistory(w, r, "access_request", request.ID)
}

func (a *API) auditHistory(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "audit-events")
	if !ok {
		return
	}
	result, err := a.app.ListAuditHistoryPage(r.Context(), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	last := ""
	if len(result.Values) > 0 {
		last = result.Values[len(result.Values)-1].UID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_events": historyOut(result.Values), "next_page_token": nextPageToken(result.HasMore, last, "audit-events"),
	})
}
