package httpapi

import (
	"net/http"
	"time"

	"grant/internal/application"
)

// accessRequestCreateBody asks for a group or role for subject, or for the
// requester when subject is empty. Anyone may ask on anyone's behalf.
type accessRequestCreateBody struct {
	Type     string      `json:"type"`
	Subject  string      `json:"subject,omitempty"`
	Target   targetInput `json:"target"`
	Reason   string      `json:"reason"`
	Duration string      `json:"duration,omitempty"`
}

// accessRequestJSON adds what it gives if approved now, the service it was
// asked through, and the last day its approval gave.
type accessRequestJSON struct {
	Type string `json:"type"`
	application.AccessRequest
	Gives   string  `json:"gives"`
	Service *string `json:"service"`
	EndsOn  *string `json:"ends_on"`
}

func accessRequestOut(request application.AccessRequest) accessRequestJSON {
	out := accessRequestJSON{Type: "access_request", AccessRequest: request, Gives: request.Gives}
	if request.Service != "" {
		out.Service = &request.Service
	}
	if request.EndsOn != nil {
		end := request.EndsOn.Format(time.DateOnly)
		out.EndsOn = &end
	}
	return out
}

// listAccessRequests lists the requests the caller may see; with
// view=approvals, only those waiting for the caller's decision.
func (a *API) listAccessRequests(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "access-requests", "view")
	if !ok {
		return
	}
	view := r.URL.Query().Get("view")
	if view != "" && view != "approvals" {
		writeProblem(w, r, http.StatusBadRequest, "invalid-query", "Invalid query", "view must be approvals when given.", nil)
		return
	}
	actor, ok := principal(r.Context())
	if !ok {
		writeAuthenticationRequired(w, r)
		return
	}
	result, err := a.app.ListVisibleAccessRequestsPage(r.Context(), actor.UserID, page, view == "approvals")
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]accessRequestJSON, 0, len(result.Values))
	for _, request := range result.Values {
		values = append(values, accessRequestOut(request))
	}
	last := ""
	if len(result.Values) > 0 {
		last = result.Values[len(result.Values)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_requests": values, "next_page_token": nextPageToken(result.HasMore, last, "access-requests")})
}

func (a *API) createAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body accessRequestCreateBody
	if !decodeJSON(w, r, jsonMediaType, &body) || !requireResourceType(w, r, body.Type, "access_request") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	actor, ok := principal(r.Context())
	if !ok {
		writeAuthenticationRequired(w, r)
		return
	}
	request, _, err := a.app.CreateAccessRequest(r.Context(), application.CreateAccessRequest{
		RequesterUserID: actor.UserID, SubjectUsername: body.Subject,
		TargetType: body.Target.Type, TargetName: body.Target.Name, Reason: body.Reason, Duration: body.Duration,
		IdempotencyKey: key, RequestHash: requestHash(body),
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/access-requests/"+request.ID)
	writeJSON(w, http.StatusCreated, accessRequestOut(request))
}

func (a *API) getAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	actor, ok := principal(r.Context())
	if !ok {
		writeAuthenticationRequired(w, r)
		return
	}
	allowed, err := a.app.CanViewAccessRequest(r.Context(), r.PathValue("request_id"), actor.UserID)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if !allowed {
		writeProblem(w, r, http.StatusNotFound, "not-found", "Resource not found", "The requested access request does not exist or is not visible to this user.", nil)
		return
	}
	request, err := a.app.FindAccessRequest(r.Context(), r.PathValue("request_id"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, accessRequestOut(request))
}

type accessDecisionBody struct {
	Type     string `json:"type"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Duration string `json:"duration,omitempty"`
}

func (a *API) decideAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body accessDecisionBody
	if !decodeJSON(w, r, jsonMediaType, &body) || !requireResourceType(w, r, body.Type, "approval_decision") {
		return
	}
	actor, ok := principal(r.Context())
	if !ok {
		writeAuthenticationRequired(w, r)
		return
	}
	request, _, err := a.app.DecideAccessRequest(r.Context(), application.DecideAccessRequest{
		RequestID: r.PathValue("request_id"), ApproverUserID: actor.UserID,
		Decision: body.Decision, Reason: body.Reason, Duration: body.Duration,
	})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, accessRequestOut(request))
}

// cancelAccessRequest withdraws a pending request (its requester) or
// cancels it (anyone who may approve it).
func (a *API) cancelAccessRequest(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	request, err := a.app.CancelAccessRequest(r.Context(), r.PathValue("request_id"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, accessRequestOut(request))
}
