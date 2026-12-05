package httpui

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"grant/internal/application"
)

// requestFormData fills the Request access form. Target is a group or role
// name; its prefix, g_ or r_, says which. Durations are the choices of how
// long: up to the target's time limit when it is known, and otherwise all,
// after "as long as allowed".
type requestFormData struct {
	Subject, Target, Reason, IdempotencyKey string
	Duration                                string
	Durations                               []durationChoice
	Limit                                   string
}

// durationChoice is one choice of how long a request gives, and the last day
// it gives when approved today.
type durationChoice struct {
	Value, Label, Ends string
}

func durationChoices(limit string) []durationChoice {
	values, _ := application.DurationChoices(limit, nil)
	out := make([]durationChoice, 0, len(values))
	for _, v := range values {
		c := durationChoice{Value: v, Label: application.DurationLabel(v)}
		if end := application.DurationEnd(v, application.Today()); end != nil {
			c.Ends = end.Format(time.DateOnly)
		}
		out = append(out, c)
	}
	return out
}

// fillDurations sets the form's choices for its target.
func (u *UI) fillDurations(r *http.Request, data *requestFormData) {
	data.Limit = ""
	known := false
	if targetType(data.Target) == "role" {
		if role, err := u.app.FindRoleByName(r.Context(), data.Target); err == nil {
			data.Limit, known = role.TimeLimit, true
		}
	} else if data.Target != "" {
		if group, err := u.app.FindGroupByName(r.Context(), data.Target); err == nil {
			data.Limit, known = group.TimeLimit, true
		}
	}
	data.Durations = durationChoices(data.Limit)
	if !known {
		data.Durations = append([]durationChoice{{Value: "", Label: "As long as allowed"}}, data.Durations...)
		return
	}
	if data.Duration == "" {
		data.Duration = data.Limit
		if data.Duration == "" {
			data.Duration = "none"
		}
	}
}

func targetType(name string) string {
	if strings.HasPrefix(name, "r_") {
		return "role"
	}
	return "group"
}

// requestsPage is the requests list: one view at a time, with how many
// each view holds.
type requestsPage struct {
	View   string
	Views  []statusFilter
	Counts application.RequestCounts
	Rows   []application.RequestRow
	Pager  pager
}

// requestPage is one request: what it asks, what it gives, the subject's
// earlier requests, who decides, and the decision bar.
type requestPage struct {
	Request   application.RequestRow
	Head      itemHead
	Tab, Base string
	Decisions []application.ApprovalDecisionRecord
	CanDecide bool
	CanCancel bool
	// Gives is every group approving brings, the new ones first; Has marks
	// those the subject has already.
	Gives    []string
	Has      map[string]bool
	Index    map[string]application.CatalogEntry
	Earlier  []application.RequestRow
	Managers []application.Manager
	// Domain is the path of the target's domain, DomainID and DomainName
	// name it for links.
	Domain, DomainID, DomainName string
	History                      historyData
	// Choices are what an approver may give: what the request gives now,
	// or shorter.
	Choices []durationChoice
	// GivesEnds is the last day the request gives if approved today.
	GivesEnds string
}

const requestsPageSize = 50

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

// accessRequests lists the requests the viewer may see. It opens on those
// waiting for the viewer's decision when there are any.
func (u *UI) accessRequests(w http.ResponseWriter, r *http.Request) {
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	view := r.URL.Query().Get("view")
	n := pageNumber(r)
	f := application.RequestFilter{View: view, Offset: n * requestsPageSize, Limit: requestsPageSize}
	if view != "waiting" && view != "decided" && view != "all" {
		f.View = "all"
	}
	rows, counts, err := u.app.ListRequests(r.Context(), identity.Principal.UserID, f)
	if err == nil && view == "" && counts.Waiting > 0 {
		f.View = "waiting"
		rows, counts, err = u.app.ListRequests(r.Context(), identity.Principal.UserID, f)
	}
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data := requestsPage{View: f.View, Counts: counts, Rows: rows}
	total := counts.All
	for _, v := range []struct {
		key, label string
		n          int
	}{{"waiting", "Waiting for me", counts.Waiting}, {"decided", "Decided", counts.Decided}, {"all", "All", counts.All}} {
		data.Views = append(data.Views, statusFilter{Value: v.key, Label: v.label, URL: "/requests?view=" + v.key, Count: v.n, On: v.key == f.View})
		if v.key == f.View {
			total = v.n
		}
	}
	data.Pager = newPagerSized(r, n, total, requestsPageSize)
	u.render(w, r, http.StatusOK, "requests", page{Title: "Requests", Data: data, Nav: "requests"})
}

// approvals is the old address of the requests waiting for the viewer.
func (u *UI) approvals(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/requests?view=waiting", http.StatusMovedPermanently)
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
	data := requestFormData{Subject: query.Get("subject"), Target: query.Get("target"), IdempotencyKey: key}
	if data.Subject == "" {
		data.Subject = identity.Principal.Username
	}
	u.fillDurations(r, &data)
	u.render(w, r, http.StatusOK, "access_request_form", page{Title: "Request access", Data: data, Nav: "requests"})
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
	data := requestFormData{Subject: strings.TrimSpace(r.PostForm.Get("subject")), Target: strings.TrimSpace(r.PostForm.Get("target")),
		Reason: r.PostForm.Get("reason"), IdempotencyKey: r.PostForm.Get("idempotency_key"), Duration: r.PostForm.Get("duration")}
	failed := func(status int, message string) {
		u.fillDurations(r, &data)
		u.render(w, r, status, "access_request_form", page{Title: "Request access", Data: data, Nav: "requests", Error: message})
	}
	if !validFormKey(data.IdempotencyKey) {
		failed(http.StatusUnprocessableEntity, "The form expired; send it again.")
		return
	}
	cmd := application.CreateAccessRequest{
		RequesterUserID: identity.Principal.UserID, SubjectUsername: data.Subject,
		TargetType: targetType(data.Target), TargetName: data.Target, Reason: data.Reason, Duration: data.Duration, IdempotencyKey: data.IdempotencyKey,
	}
	cmd.RequestHash = formHash(cmd)
	request, _, err := u.app.CreateAccessRequest(r.Context(), cmd)
	if err != nil {
		failed(statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/requests/"+url.PathEscape(request.ID), "Sent. Its approvers see it under Requests.")
}

func (u *UI) accessRequestOverview(w http.ResponseWriter, r *http.Request) {
	u.requestPageTab(w, r, "")
}
func (u *UI) accessRequestHistory(w http.ResponseWriter, r *http.Request) {
	u.requestPageTab(w, r, "history")
}

func (u *UI) requestPageTab(w http.ResponseWriter, r *http.Request, tab string) {
	ctx := r.Context()
	identity, ok := uiIdentity(ctx)
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	id := r.PathValue("id")
	visible, err := u.app.CanViewAccessRequest(ctx, id, identity.Principal.UserID)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	if !visible {
		u.notFound(w, r)
		return
	}
	q, err := u.app.GetRequestRow(ctx, id)
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	data := requestPage{Request: q, Tab: tab, Base: "/requests/" + q.ID}
	limit := q.Gives
	if limit == "none" {
		limit = ""
	}
	data.Choices = durationChoices(limit)
	if end := application.DurationEnd(q.Gives, application.Today()); end != nil {
		data.GivesEnds = end.Format(time.DateOnly)
	}
	if data.CanDecide, err = u.app.CanDecideAccessRequest(ctx, id, identity.Principal.UserID); err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	data.CanCancel = q.Status == "pending" && (data.CanDecide || q.RequesterUsername == identity.Principal.Username)
	if data.Index, err = u.app.CatalogIndex(ctx); err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	key := "g:" + q.Target.Name
	if q.Target.Type == "role" {
		key = "r:" + q.Target.Name
	}
	data.Domain = data.Index[key].Domain
	data.DomainName = data.Domain
	if dom, err := u.app.FindDomainByPath(ctx, data.Domain); err == nil {
		data.DomainID, data.DomainName = dom.ID, dom.DisplayName
	}
	switch tab {
	case "":
		if data.Decisions, err = u.app.ListApprovalDecisions(ctx, id); err != nil {
			u.appError(w, r, err, "/requests")
			return
		}
		inc, err := u.app.ListInclusions(ctx)
		if err != nil {
			u.appError(w, r, err, "/requests")
			return
		}
		seen := map[string]bool{}
		if q.Target.Type == "role" {
			descendants(inc, inc.RoleGives[q.Target.Name], seen)
		} else {
			descendants(inc, []string{q.Target.Name}, seen)
		}
		if data.Has, err = u.app.UserGroupNames(ctx, q.SubjectID()); err != nil {
			u.appError(w, r, err, "/requests")
			return
		}
		for g := range seen {
			if data.Index["g:"+g].Status == "active" {
				data.Gives = append(data.Gives, g)
			}
		}
		slices.SortFunc(data.Gives, func(a, b string) int {
			if data.Has[a] != data.Has[b] {
				if data.Has[b] {
					return -1
				}
				return 1
			}
			if a == q.Target.Name || b == q.Target.Name {
				if a == q.Target.Name {
					return -1
				}
				return 1
			}
			return strings.Compare(a, b)
		})
		earlier, _, err := u.app.ListRequests(ctx, identity.Principal.UserID, application.RequestFilter{View: "all", SubjectID: q.SubjectID(), Limit: 21})
		if err != nil {
			u.appError(w, r, err, "/requests")
			return
		}
		for _, e := range earlier {
			if e.ID != q.ID && len(data.Earlier) < 20 {
				data.Earlier = append(data.Earlier, e)
			}
		}
		if data.Managers, err = u.app.DomainManagers(ctx, data.Domain); err != nil {
			u.appError(w, r, err, "/requests")
			return
		}
	case "history":
		if data.History, err = u.fullHistory(r, "access_request", q.ID, "", data.Base); err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
	}
	title := q.SubjectName + " asks for " + q.TargetDisplayName
	if q.KeepLonger {
		title = q.SubjectName + " asks to keep " + q.TargetDisplayName + " longer"
	}
	h := itemHead{BackURL: "/requests", BackLabel: "Requests", Kind: "Access request", Title: title, Name: q.SubjectUsername + " · " + q.Target.Name,
		Status: q.Status, Tabs: tabs(data.Base, tab, [3]string{"", "Overview", ""}, [3]string{"history", "History", ""})}
	if data.CanCancel {
		label := "Cancel request"
		if q.RequesterUsername == identity.Principal.Username {
			label = "Withdraw request"
		}
		h.More = []menuItem{{Label: label, Icon: "x", URL: data.Base + "/cancel", Post: true, Danger: true,
			Confirm: label + "? Nobody can decide it after that."}}
	}
	data.Head = h
	u.render(w, r, http.StatusOK, "request_page", page{Title: title, Data: data, Nav: "requests"})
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
		Decision: r.PostForm.Get("decision"), Reason: r.PostForm.Get("reason"), Duration: r.PostForm.Get("duration"),
	})
	if err != nil {
		u.appError(w, r, err, "/requests/"+id)
		return
	}
	message := "Decided."
	if decided, err := u.app.FindAccessRequest(r.Context(), id); err == nil {
		told, _ := u.app.RequesterTold(r.Context(), decided.RequesterID())
		ends := ""
		if decided.EndsOn != nil {
			ends = decided.EndsOn.Format(time.DateOnly)
		}
		message = application.DecidedNotice{Status: decided.Status, Subject: decided.SubjectUsername, Target: decided.Target.Name,
			Requester: decided.RequesterUsername, EndsOn: ends, Keep: decided.KeepLonger, Told: told,
			StillNeeds: decided.ApprovalsRequired - decided.Approvals}.String()
	}
	u.done(w, r, "/requests/"+url.PathEscape(id), message)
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
	u.done(w, r, "/requests/"+url.PathEscape(id), "Cancelled. Nobody can decide it now.")
}
