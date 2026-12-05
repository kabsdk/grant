package accounthttp

import (
	"context"
	"grant/internal/clock"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

const (
	waitingID = "00000000-0000-7000-8000-000000000021"
	nextID    = "00000000-0000-7000-8000-000000000022"
)

type requestsFixture struct {
	*loginBackend
	queries   []p.RequestQuery
	decisions []p.RequestDecision
	withdrawn []p.ID
	detail    p.RequestDetail
	missing   bool
	err       error
	outcome   p.DecisionOutcome
}

func (f *requestsFixture) RequestNav(context.Context, p.Secret) (*p.RequestNav, error) {
	return &p.RequestNav{Username: "erin", Mine: 1, Waiting: 3, Approver: true}, nil
}
func (f *requestsFixture) Requests(_ context.Context, _ p.Secret, q p.RequestQuery) (*p.RequestList, error) {
	f.queries = append(f.queries, q)
	list := &p.RequestList{Total: 60, Matched: 60, Waiting: 3, ByMe: 7}
	if q.Query != "" {
		list.Matched = 1
	}
	list.Requests = []p.RequestSummary{{ID: waitingID, Target: "Holdfast editor", Kind: "role", Service: "Holdfast", ServiceGone: true,
		Subject: "Ulla Krogh", SubjectUsername: "ullakro2", Requester: "Ulla Krogh", HowLong: "6 months", Status: "pending",
		ApprovalsRequired: 1, CreatedAt: "2026-10-14T09:00:00Z"}}
	return list, nil
}
func (f *requestsFixture) Request(context.Context, p.Secret, p.ID) (*p.RequestDetail, error) {
	if f.missing {
		return nil, &accounts.Error{Code: "not_found"}
	}
	return &f.detail, nil
}
func (f *requestsFixture) DecideRequest(_ context.Context, _ p.Secret, _ p.ID, d p.RequestDecision) (*p.DecisionOutcome, error) {
	f.decisions = append(f.decisions, d)
	return &f.outcome, f.err
}
func (f *requestsFixture) WithdrawServiceRequest(_ context.Context, _ p.Secret, id p.ID, _ p.EmptyMutation) error {
	f.withdrawn = append(f.withdrawn, id)
	return f.err
}

// waitingDetail is a request for a role that gives rights in Grant, so
// approving it takes the approver's password.
func waitingDetail() p.RequestDetail {
	return p.RequestDetail{Request: p.RequestSummary{ID: waitingID, Target: "Holdfast editor", TargetName: "r_holdfast_editor", Kind: "role", Service: "Holdfast",
		Subject: "Ulla Krogh", SubjectUsername: "ullakro2", Requester: "Ulla Krogh", RequesterUsername: "ullakro2", Status: "pending", ApprovalsRequired: 1,
		CreatedAt: "2026-10-14T09:00:00Z"},
		Reason: "Restores for the photo library.", Asked: "6 months", Gives: "6m", GivesLabel: "6 months", GivesEnds: "2027-06-04", TimeLimit: "6 months",
		Choices: []p.Duration{{Code: "1m", Label: "1 month"}, {Code: "6m", Label: "6 months"}},
		Brings: []p.BroughtGroup{{Name: "g_holdfast_editor", DisplayName: "Holdfast editors"},
			{Name: "g_holdfast_viewer", DisplayName: "Holdfast viewers", Has: true, Until: "2027-01-01"}},
		History:   []p.RequestEvent{{At: "2026-10-14T09:00:00Z", Text: "Asked for Holdfast editor for 6 months", By: "Ulla Krogh"}},
		CanDecide: true, NeedsPassword: true, RequesterEmailed: true}
}

func TestRequestListsTakeOnlyASearchAndAPage(t *testing.T) {
	c := config(t)
	f := &requestsFixture{loginBackend: &loginBackend{}}
	h := New(c, f)
	get := func(path string) *httptest.ResponseRecorder {
		r := request(path)
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/account/approvals?q=x&next=/evil", "/account/approvals?q=a&q=b", "/account/approvals?page=0", "/account/approvals?page=01",
		"/account/approvals?q=" + strings.Repeat("q", p.MaxQuery+1), "/account/services?page=2", "/account?page=2", "/account/requests/" + waitingID + "?q=x"} {
		if w := get(path); w.Code != 400 {
			t.Fatalf("%s answered %d", path, w.Code)
		}
	}
	if len(f.queries) != 0 {
		t.Fatal("a refused query reached the backend")
	}

	w := get("/account/approvals?q=+ulla+&page=2")
	body := w.Body.String()
	for _, want := range []string{"<h1>Approvals</h1>", `href="/account/approvals" aria-current="page">Waiting for you<span class="n">3</span>`,
		`Decided by you<span class="n">7</span>`, `value="ulla"`, "1 of 60 waiting", `data-href="/account/approvals/` + waitingID + `"`,
		"No longer offered", "0 of 1", `href="/account/approvals" aria-current="page">Approvals`,
		// The zone is named once, in the heading; on a phone each value
		// follows its column's name.
		`<th scope="col">Asked, ` + clock.ZoneName() + `</th>`, `<td data-label="Asked, ` + clock.ZoneName() + `">` + moment("2026-10-14T09:00:00Z") + `</td>`,
		`<td data-label="Approvals">0 of 1</td>`} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("approvals lacks %q (status %d)", want, w.Code)
		}
	}
	if q := f.queries[0]; q.View != "waiting" || q.Query != "ulla" || q.Offset != p.RequestPageSize {
		t.Fatal("search or page not passed on:", q)
	}
	w = get("/account/decided")
	if q := f.queries[1]; w.Code != 200 || q.View != "byme" || q.Offset != 0 || !strings.Contains(w.Body.String(), "60 decided") ||
		!strings.Contains(w.Body.String(), `href="/account/decided" aria-current="page">Decided by you`) {
		t.Fatal("decided tab:", w.Code, q)
	}
	// Your requests: what waits, then a page of what was decided.
	w = get("/account/requests?page=2")
	body = w.Body.String()
	if w.Code != 200 || len(f.queries) != 4 || f.queries[2].View != "pending" || f.queries[3] != (p.RequestQuery{View: "decided", Offset: p.RequestPageSize}) ||
		!strings.Contains(body, "<h1>Your requests</h1>") || !strings.Contains(body, "51–60 of 60") || !strings.Contains(body, `href="/account/requests">Previous</a>`) ||
		!strings.Contains(body, `<th scope="col">Asked, `+clock.ZoneName()+`</th>`) || !strings.Contains(body, `<td data-label="Asked by" title="Ulla Krogh">`) {
		t.Fatal("your requests:", w.Code, f.queries)
	}
}

func TestDecidingARequest(t *testing.T) {
	c := config(t)
	f := &requestsFixture{loginBackend: &loginBackend{}, detail: waitingDetail()}
	h := New(c, f)
	send := func(r *http.Request) *httptest.ResponseRecorder {
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		r := request(path)
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		return send(r)
	}
	page := "/account/approvals/" + waitingID
	w := send(request(page))
	body := w.Body.String()
	for _, want := range []string{"<h1>Ulla Krogh asks for Holdfast editor</h1>", "Role in Holdfast", "Your decision", `action="` + page + `"`,
		`<option value="6m" selected>6 months</option>`, "Ulla asked for 6 months. You can shorten it.", `name="password" autocomplete="current-password"`,
		"Holdfast editor gives rights in Management.", "Your approval is the last one needed.", `id="reject"`, "Ulla is told your reason.",
		"until 4 Jun 2027 if approved today", "Restores for the photo library.", "2 groups · 1 new", `<span class="badge good">New</span>`,
		"Has it until 1 Jan 2027", "Ulla didn&#39;t ask for it before.", "Asked for Holdfast editor for 6 months", "← Approvals",
		// Names, with the technical ones on hover; the reason is part of
		// the decision.
		`<span title="ullakro2">Ulla Krogh</span>`, `<span title="r_holdfast_editor">Holdfast editor</span>`, `<td title="g_holdfast_editor">Holdfast editors</td>`,
		"What it gives", `<div class="k">Ulla's reason</div><p>“Restores for the photo library.”</p>`} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("request page lacks %q (status %d)", want, w.Code)
		}
	}
	if strings.Contains(body, `mono hint`) || strings.Count(body, "Restores for the photo library.") != 1 || strings.Contains(body, waitingID+"<") {
		t.Fatal("the request page shows a technical name or ID as text, or the reason twice")
	}
	// Under Your requests the same request shows no decision.
	if w = send(request("/account/requests/" + waitingID)); w.Code != 200 || strings.Contains(w.Body.String(), "Your decision") ||
		!strings.Contains(w.Body.String(), "Restores for the photo library.") {
		t.Fatal("a decision offered outside Approvals, or the reason left out:", w.Code)
	}

	csrf := strings.Repeat("A", 43)
	reject := func(reason string) url.Values {
		return url.Values{"csrf_token": {csrf}, "decision": {"reject"}, "reason": {reason}}
	}
	for _, reason := range []string{"", "  \r\n ", strings.Repeat("a", 501)} {
		if w = post(page, reject(reason)); w.Code != 422 || len(f.decisions) != 0 || !strings.Contains(w.Body.String(), `data-open`) {
			t.Fatalf("rejection with reason %q: %d, %d decisions", reason, w.Code, len(f.decisions))
		}
	}
	if w = post(page, url.Values{"csrf_token": {csrf}, "decision": {"approve"}, "duration": {"6m"}, "reason": {"sneaked"}}); w.Code != 400 || len(f.decisions) != 0 {
		t.Fatal("an approval with a reason reached the backend:", w.Code)
	}
	if w = post("/account/requests/"+waitingID, url.Values{"csrf_token": {csrf}, "decision": {"approve"}, "duration": {"6m"}}); w.Code != 404 || len(f.decisions) != 0 {
		t.Fatal("a decision accepted under Your requests:", w.Code)
	}

	f.err = &accounts.Error{Code: "authentication_failed"}
	w = post(page, url.Values{"csrf_token": {csrf}, "decision": {"approve"}, "duration": {"1m"}, "password": {"wrong"}})
	if w.Code != 401 || !strings.Contains(w.Body.String(), "That password was not accepted.") || !strings.Contains(w.Body.String(), `<option value="1m" selected>`) {
		t.Fatal("wrong password not explained, or the chosen duration lost:", w.Code)
	}
	f.err = &accounts.Error{Code: "state_changed"}
	if w = post(page, reject("Ask for viewer.")); w.Code != 409 || !strings.Contains(w.Body.String(), "changed in the meantime") {
		t.Fatal("conflict not explained:", w.Code)
	}

	f.err = nil
	f.outcome = p.DecisionOutcome{Request: p.RequestSummary{Status: "approved", Subject: "Ulla Krogh", Target: "Holdfast editor", EndsOn: "2026-11-04"}, Next: nextID,
		Message: "Approved. Ulla Krogh has Holdfast editor until 4 Nov 2026."}
	w = post(page, url.Values{"csrf_token": {csrf}, "decision": {"approve"}, "duration": {"1m"}, "password": {"right"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/approvals/"+nextID {
		t.Fatal("approval did not go on to the next request:", w.Code, w.Header().Get("Location"))
	}
	if d := f.decisions[len(f.decisions)-1]; d.Decision != "approve" || d.Duration != "1m" || d.Password != "right" || d.Reason != "" {
		t.Fatal("approval not passed on:", d)
	}
	flash := w.Result().Cookies()
	if len(flash) == 0 {
		t.Fatal("no message for the next page")
	}
	r := request("/account/approvals/" + nextID)
	for _, cookie := range flash {
		r.AddCookie(cookie)
	}
	if w = send(r); w.Code != 200 || !strings.Contains(w.Body.String(), "Approved. Ulla Krogh has Holdfast editor until 4 Nov 2026. The next request waiting for you is below.") {
		t.Fatal("the next page did not say what the decision did, and that the next request is below:", w.Code)
	}

	f.outcome = p.DecisionOutcome{Request: p.RequestSummary{Status: "rejected", Requester: "Ulla Krogh"}, Message: "Rejected."}
	w = post(page, reject(" Ask for viewer.\r\nIt is enough. "))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/account/approvals" ||
		f.decisions[len(f.decisions)-1].Reason != "Ask for viewer.\nIt is enough." {
		t.Fatal("rejection:", w.Code, f.decisions[len(f.decisions)-1])
	}

	// Withdrawing is the requester's, under Your requests only.
	if w = post(page+"/withdraw", url.Values{"csrf_token": {csrf}}); w.Code != 404 || len(f.withdrawn) != 0 {
		t.Fatal("withdraw answered under Approvals:", w.Code)
	}
	if w = post("/account/requests/"+waitingID+"/withdraw", url.Values{"csrf_token": {csrf}}); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/account/requests/"+waitingID || len(f.withdrawn) != 1 {
		t.Fatal("withdraw:", w.Code, f.withdrawn)
	}

	for _, path := range []string{"/account/approvals/not-an-id", "/account/requests/" + waitingID + "/approve", "/account/approvals/" + waitingID + "/"} {
		if w = send(request(path)); w.Code != 404 {
			t.Fatalf("%s answered %d", path, w.Code)
		}
	}
	f.missing = true
	if w = send(request(page)); w.Code != 404 || !strings.Contains(w.Body.String(), "Request not found") {
		t.Fatal("someone else's request:", w.Code)
	}
}

func TestThemeIsKeptInACookie(t *testing.T) {
	c := config(t)
	h := New(c, &requestsFixture{loginBackend: &loginBackend{}})
	choose := func(theme, csrf string) *httptest.ResponseRecorder {
		r := request("/account/theme")
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = io.NopCloser(strings.NewReader(url.Values{"csrf_token": {csrf}, "theme": {theme}}.Encode()))
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := choose("dark", strings.Repeat("B", 43)); w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatal("a forged form set the look:", w.Code)
	}
	w := choose("dark", strings.Repeat("A", 43))
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 || cookies[0].Name != "__Host-grant_account_theme" || cookies[0].Value != "dark" || !cookies[0].HttpOnly {
		t.Fatal("look not kept:", w.Code, cookies)
	}
	r := request("/account/approvals")
	r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
	r.AddCookie(cookies[0])
	page := httptest.NewRecorder()
	h.ServeHTTP(page, r)
	if !strings.Contains(page.Body.String(), `<html lang="en" data-theme="dark">`) {
		t.Fatal("page not dark")
	}
	if w = choose("system", strings.Repeat("A", 43)); len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("System did not forget the look")
	}
}

// Days left count days in time_zone: half an hour after midnight in
// Copenhagen it is already the last day there, and still the day before in
// UTC.
func TestDaysLeftCountsDaysInTheTimeZone(t *testing.T) {
	defer clock.SetZone(clock.Zone())
	copenhagen, err := time.LoadLocation("Europe/Copenhagen")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		zone *time.Location
		now  time.Time
		want string
	}{
		{time.UTC, time.Date(2026, 12, 6, 0, 30, 0, 0, copenhagen), "tomorrow"},
		{copenhagen, time.Date(2026, 12, 6, 0, 30, 0, 0, copenhagen), "today"},
		{copenhagen, time.Date(2026, 12, 5, 23, 30, 0, 0, time.UTC), "today"},
		{time.UTC, time.Date(2026, 12, 6, 0, 30, 0, 0, time.UTC), "today"},
		{copenhagen, time.Date(2026, 12, 1, 22, 59, 0, 0, time.UTC), "in 5 days"},
	} {
		clock.SetZone(c.zone)
		if got := daysLeftOn("2026-12-06", c.now); got != c.want {
			t.Errorf("in %s at %s: %q, want %q", c.zone, c.now, got, c.want)
		}
	}
}
