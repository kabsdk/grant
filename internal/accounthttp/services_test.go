package accounthttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

type servicesBrowserFixture struct {
	*loginBackend
	requests []p.ServiceRoleRequest
	err      error
}

func (f *servicesBrowserFixture) Services(context.Context, p.Secret) (*p.ServiceCatalog, error) {
	return &p.ServiceCatalog{Username: "erin", Services: []p.CatalogService{{
		ID: "00000000-0000-7000-8000-000000000001", DisplayName: "Matrix", Description: "Matrix is a message service.", URL: "https://matrix.example.test",
		CanAsk: true, Roles: []p.CatalogRole{
			{ID: "00000000-0000-7000-8000-000000000002", DisplayName: "Matrix user", State: "available", TimeLimit: "3 months",
				Durations: []p.Duration{{Code: "1w", Label: "1 week"}, {Code: "1m", Label: "1 month"}, {Code: "3m", Label: "3 months"}}, Duration: "3m"},
			{ID: "00000000-0000-7000-8000-000000000003", DisplayName: "Matrix moderator", State: "pending", Request: "00000000-0000-7000-8000-000000000004"},
			{ID: "00000000-0000-7000-8000-000000000006", DisplayName: "Matrix guest", State: "held"},
			{ID: "00000000-0000-7000-8000-000000000009", DisplayName: "Matrix bridge", State: "held", EndsOn: "2026-10-20", TimeLimit: "3 months",
				Durations: []p.Duration{{Code: "1m", Label: "1 month", Ends: "2026-12-20"}, {Code: "none", Label: "No end"}}, Duration: "1m"},
			{ID: "00000000-0000-7000-8000-000000000010", DisplayName: "Matrix bots", State: "keeping", EndsOn: "2026-10-21", Request: "00000000-0000-7000-8000-000000000011"},
		},
	}, {
		// Only some groups may ask here, and erin is in none: what she holds
		// stays under Your access, with nothing to ask for.
		ID: "00000000-0000-7000-8000-000000000012", DisplayName: "Jenkins", Roles: []p.CatalogRole{
			{ID: "00000000-0000-7000-8000-000000000013", DisplayName: "Jenkins operator", State: "held", EndsOn: "2026-10-22"},
		},
	}}}, nil
}
func (f *servicesBrowserFixture) RequestServiceRole(_ context.Context, _ p.Secret, r p.ServiceRoleRequest) error {
	f.requests = append(f.requests, r)
	return f.err
}

func TestServicesPageAsksForOwnAccess(t *testing.T) {
	c := config(t)
	f := &servicesBrowserFixture{loginBackend: &loginBackend{}}
	h := New(c, f)
	signedIn := func(r *http.Request) *httptest.ResponseRecorder {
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
		return signedIn(r)
	}
	w := signedIn(request("/account/services"))
	body := w.Body.String()
	for _, want := range []string{`<h1>Services</h1>`, `href="https://matrix.example.test"`, "Matrix is a message service.", "You have this",
		`action="/account/services/request"`, `name="role_id" value="00000000-0000-7000-8000-000000000002"`, `href="/account/services" aria-current="page">Services</a>`,
		`<option value="3m" selected>3 months</option>`, "Matrix gives it for 3 months at most.", `name="reason" maxlength="500"`,
		`>Request</summary>`, `id="ask-00000000-0000-7000-8000-000000000001-00000000-0000-7000-8000-000000000002"`,
		"Until 20 Oct 2026", ">Ask to keep it longer</summary>", "Keep it for", `<p class="hint" data-until>Until 20 Dec 2026 if approved today.</p>`,
		`<option value="1m" data-ends="20 Dec 2026" selected>1 month</option>`, `<option value="none">No end</option>`,
		"Need something that isn't listed? Ask your administrator.", `placeholder="Find a service or role"`, "1 service<",
		`<a href="/account/requests/00000000-0000-7000-8000-000000000004">See request</a>`,
		`<a class="badge warn" href="/account/requests/00000000-0000-7000-8000-000000000011">Waiting to keep it</a>`} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("services page lacks %q (status %d)", want, w.Code)
		}
	}
	if strings.Count(body, `action="/account/services/request"`) != 2 || strings.Contains(body, "withdraw") {
		t.Fatal("a held role without an end, or a waiting one, offered an action")
	}
	if strings.Contains(body, "Jenkins") {
		t.Fatal("Services shows a service erin may not ask from")
	}
	if strings.Contains(body, "No time limit") || strings.Contains(body, "Counted from the day") || strings.Count(body, "at most.</p>") != 2 {
		t.Fatal("a role without a time limit has a hint, or one with a limit lacks it")
	}
	// A search keeps the services or roles whose names say it.
	for query, want := range map[string][]string{"MODERATOR": {"Matrix moderator", "1 of 1 service"}, "message service": {"Matrix guest", "1 of 1 service"},
		"payroll": {"No service or role matches “payroll”.", "0 of 1 service", "Need something that isn't listed?"}} {
		w := signedIn(request("/account/services?q=" + url.QueryEscape(query)))
		found := w.Body.String()
		for _, text := range want {
			if w.Code != 200 || !strings.Contains(found, text) {
				t.Fatalf("searching %q: lacks %q (%d)", query, text, w.Code)
			}
		}
		if query == "MODERATOR" && strings.Contains(found, "Matrix guest") {
			t.Fatal("search kept a role that doesn't match")
		}
	}
	catalog, _ := f.Services(context.Background(), "")
	var jenkins, bridge accessRow
	for _, row := range accessRows(catalog) {
		switch row.Name {
		case "Jenkins operator":
			jenkins = row
		case "Matrix bridge":
			bridge = row
		}
	}
	if jenkins.Service != "Jenkins" || jenkins.Until == "" || jenkins.Keep != "" ||
		bridge.Keep != "/account/services#ask-00000000-0000-7000-8000-000000000001-00000000-0000-7000-8000-000000000009" {
		t.Fatalf("Your access lost what erin holds from Jenkins, or offered to keep it longer: %+v %+v", jenkins, bridge)
	}
	if w = signedIn(request("/account/services/request")); w.Code != 404 {
		t.Fatal("request accepted over GET:", w.Code)
	}
	if w = post("/account/services/withdraw", url.Values{"csrf_token": {strings.Repeat("A", 43)}}); w.Code != 404 {
		t.Fatal("withdrawing moved to the request's page, yet the old route answered:", w.Code)
	}
	csrf := strings.Repeat("A", 43)
	ask := func(role, reason string) url.Values {
		return url.Values{"csrf_token": {csrf}, "service_id": {"00000000-0000-7000-8000-000000000001"}, "role_id": {role}, "duration": {"1m"}, "reason": {reason}}
	}
	w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000002", " For the\r\nnew project. "))
	if w.Code != 200 || len(f.requests) != 1 || f.requests[0].RoleID != "00000000-0000-7000-8000-000000000002" || f.requests[0].Duration != "1m" ||
		f.requests[0].Reason != "For the\nnew project." || !strings.Contains(w.Body.String(), "Request sent. You get access once it is approved.") {
		t.Fatal("request not sent:", w.Code, f.requests)
	}
	// A line break counts once, as the browser counts it.
	if w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000002", strings.Repeat("a\r\n", 250))); w.Code != 200 || len(f.requests) != 2 {
		t.Fatal("500 characters with line breaks refused:", w.Code)
	}
	if w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000002", strings.Repeat("a", 501))); w.Code != 400 ||
		len(f.requests) != 2 || !strings.Contains(w.Body.String(), "Keep the reason under 500 characters.") {
		t.Fatal("long reason reached the backend:", w.Code)
	}
	if w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000010", "")); !strings.Contains(w.Body.String(), "Once it is approved, you keep it longer.") {
		t.Fatal("keeping not confirmed:", w.Code)
	}
	f.requests = f.requests[:1]
	w = post("/account/services/request", url.Values{"csrf_token": {csrf}, "role_id": {"00000000-0000-7000-8000-000000000002"}, "user_id": {"forged"}})
	if w.Code != 400 || len(f.requests) != 1 {
		t.Fatal("forged form reached the backend:", w.Code)
	}
	f.err = &accounts.Error{Code: "state_changed"}
	w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000002", ""))
	if w.Code != 409 || !strings.Contains(w.Body.String(), "changed in the meantime") {
		t.Fatal("conflict not explained:", w.Code)
	}
	f.err = &accounts.Error{Code: "authentication_required"}
	w = post("/account/services/request", ask("00000000-0000-7000-8000-000000000002", ""))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatal("expired session not sent to sign in:", w.Code)
	}
}
