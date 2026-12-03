package httpui

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"grant/internal/application"
)

type requestFormData struct {
	Subject, TargetType, TargetName, Reason, IdempotencyKey string
}

type accessRequestListData struct {
	Heading  string
	Requests []application.AccessRequest
	NextURL  string
	Approval bool
}

type accessRequestDetailData struct {
	Request    application.AccessRequest
	Decisions  []application.ApprovalDecisionRecord
	CanDecide  bool
	CanCancel  bool
	TargetPath string
	History    historyData
}

func randomFormKey() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func formHash(value any) string {
	encoded, _ := json.Marshal(value)
	digest := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", digest)
}

func validFormKey(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 24
}

func (u *UI) accessRequests(w http.ResponseWriter, r *http.Request) {
	u.renderAccessRequests(w, r, false)
}

func (u *UI) approvals(w http.ResponseWriter, r *http.Request) {
	u.renderAccessRequests(w, r, true)
}

// renderAccessRequests lists the requests the user made or that are for
// them (all requests for root owners), or those awaiting their decision.
func (u *UI) renderAccessRequests(w http.ResponseWriter, r *http.Request, approvalsOnly bool) {
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	result, err := u.app.ListVisibleAccessRequestsPage(r.Context(), identity.Principal.UserID, application.Page{After: r.URL.Query().Get("after"), Limit: 100}, approvalsOnly)
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	values := result.Values
	if !approvalsOnly && !identity.IsAdmin {
		values = values[:0]
		for _, request := range result.Values {
			if request.RequesterUsername == identity.Principal.Username || request.SubjectUsername == identity.Principal.Username {
				values = append(values, request)
			}
		}
	}
	heading := "Requests"
	path := "/requests"
	if approvalsOnly {
		heading, path = "Waiting for your approval", "/approvals"
	} else if !identity.IsAdmin {
		heading = "My requests"
	}
	data := accessRequestListData{Heading: heading, Requests: values, Approval: approvalsOnly}
	if result.HasMore && len(result.Values) > 0 {
		data.NextURL = path + "?after=" + url.QueryEscape(result.Values[len(result.Values)-1].ID)
	}
	u.render(w, r, http.StatusOK, "access_request_list", page{Title: heading, Data: data})
}

func (u *UI) accessRequestNew(w http.ResponseWriter, r *http.Request) {
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	key, err := randomFormKey()
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	query := r.URL.Query()
	data := requestFormData{Subject: query.Get("subject"), TargetType: query.Get("type"), TargetName: query.Get("name"), IdempotencyKey: key}
	if data.Subject == "" {
		data.Subject = identity.Principal.Username
	}
	if data.TargetType != "group" {
		data.TargetType = "role"
	}
	u.render(w, r, http.StatusOK, "access_request_form", page{Title: "Request access", Data: data})
}

func (u *UI) accessRequestCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	data := requestFormData{
		Subject: r.PostForm.Get("subject"), TargetType: r.PostForm.Get("target_type"),
		TargetName: r.PostForm.Get("target_name"), Reason: r.PostForm.Get("reason"), IdempotencyKey: r.PostForm.Get("idempotency_key"),
	}
	if !validFormKey(data.IdempotencyKey) {
		u.render(w, r, http.StatusUnprocessableEntity, "access_request_form", page{Title: "Request access", Error: "The form submission key is invalid; reload the form and try again.", Data: data})
		return
	}
	cmd := application.CreateAccessRequest{
		RequesterUserID: identity.Principal.UserID, SubjectUsername: data.Subject,
		TargetType: data.TargetType, TargetName: data.TargetName, Reason: data.Reason, IdempotencyKey: data.IdempotencyKey,
	}
	cmd.RequestHash = formHash(cmd)
	request, _, err := u.app.CreateAccessRequest(r.Context(), cmd)
	if err != nil {
		u.render(w, r, statusFor(err), "access_request_form", page{Title: "Request access", Error: errorMessage(err), Data: data})
		return
	}
	http.Redirect(w, r, "/requests/"+url.PathEscape(request.ID), http.StatusSeeOther)
}

func (u *UI) accessRequestDetail(w http.ResponseWriter, r *http.Request) {
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	id := r.PathValue("id")
	visible, err := u.app.CanViewAccessRequest(r.Context(), id, identity.Principal.UserID)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	if !visible {
		u.notFound(w, r)
		return
	}
	request, err := u.app.FindAccessRequest(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	decisions, err := u.app.ListApprovalDecisions(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	canDecide, err := u.app.CanDecideAccessRequest(r.Context(), id, identity.Principal.UserID)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	data := accessRequestDetailData{
		Request: request, Decisions: decisions, CanDecide: canDecide, TargetPath: request.Target.Type + "s",
		CanCancel: request.Status == "pending" && (canDecide || request.RequesterUsername == identity.Principal.Username),
	}
	data.History, err = u.optionalHistory(r.Context(), "access_request", request.ID, "/requests/"+url.PathEscape(request.ID)+"/history")
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	u.render(w, r, http.StatusOK, "access_request_detail", page{Title: "Request for " + request.Target.Name, Data: data})
}

func (u *UI) accessRequestDecision(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	id := r.PathValue("id")
	_, _, err := u.app.DecideAccessRequest(r.Context(), application.DecideAccessRequest{
		RequestID: id, ApproverUserID: identity.Principal.UserID,
		Decision: r.PostForm.Get("decision"), Reason: r.PostForm.Get("reason"),
	})
	if err != nil {
		u.appError(w, r, err, "/requests/"+id)
		return
	}
	http.Redirect(w, r, "/requests/"+url.PathEscape(id), http.StatusSeeOther)
}

func (u *UI) accessRequestCancel(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, err := u.app.CancelAccessRequest(r.Context(), id); err != nil {
		u.appError(w, r, err, "/requests/"+id)
		return
	}
	http.Redirect(w, r, "/requests/"+url.PathEscape(id), http.StatusSeeOther)
}
