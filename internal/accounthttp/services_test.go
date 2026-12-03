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
	requests    []p.ServiceRoleRequest
	withdrawals []p.ID
	err         error
}

func (f *servicesBrowserFixture) Services(context.Context, p.Secret) (*p.ServiceCatalog, error) {
	return &p.ServiceCatalog{Username: "erin", Services: []p.CatalogService{{
		ID: "00000000-0000-7000-8000-000000000001", DisplayName: "Matrix", Description: "Matrix is a message service.", URL: "https://matrix.example.test",
		Roles: []p.CatalogRole{
			{ID: "00000000-0000-7000-8000-000000000002", DisplayName: "Matrix user", State: "available"},
			{ID: "00000000-0000-7000-8000-000000000003", DisplayName: "Matrix moderator", State: "pending"},
			{ID: "00000000-0000-7000-8000-000000000005", DisplayName: "Matrix admin", State: "pending"},
			{ID: "00000000-0000-7000-8000-000000000006", DisplayName: "Matrix guest", State: "held"},
		},
	}}, Requests: []p.CatalogRequest{
		{ID: "00000000-0000-7000-8000-000000000004", Target: "Matrix moderator", Status: "pending", CreatedAt: "2026-10-14T09:00:00Z", Withdrawable: true},
		{ID: "00000000-0000-7000-8000-000000000007", Target: "Matrix admin", Status: "pending", CreatedAt: "2026-10-13T09:00:00Z"},
		{ID: "00000000-0000-7000-8000-000000000008", Target: "Old chat", Status: "approved", CreatedAt: "2026-10-01T09:00:00Z", ResolvedAt: "2026-10-02T09:00:00Z"},
	}}, nil
}
func (f *servicesBrowserFixture) RequestServiceRole(_ context.Context, _ p.Secret, r p.ServiceRoleRequest) error {
	f.requests = append(f.requests, r)
	return f.err
}
func (f *servicesBrowserFixture) WithdrawServiceRequest(_ context.Context, _ p.Secret, id p.ID, _ p.EmptyMutation) error {
	f.withdrawals = append(f.withdrawals, id)
	return f.err
}

func TestServicesPageRequestsAndWithdrawsOwnAccess(t *testing.T) {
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
		`action="/account/services/request"`, `name="role_id" value="00000000-0000-7000-8000-000000000002"`,
		`action="/account/services/withdraw"`, `name="request_id" value="00000000-0000-7000-8000-000000000004"`, `href="/account/services" aria-current="page">Services</a>`,
		"Your requests", "Requested 2026-10-14", "Old chat", "closed 2026-10-02", `<span class="badge good">Approved</span>`} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("services page lacks %q (status %d)", want, w.Code)
		}
	}
	if strings.Count(body, `action="/account/services/withdraw"`) != 1 || strings.Count(body, `action="/account/services/request"`) != 1 {
		t.Fatal("someone else's request, or a held role, offered an action")
	}
	if w = signedIn(request("/account/services/request")); w.Code != 404 {
		t.Fatal("request accepted over GET:", w.Code)
	}
	csrf := strings.Repeat("A", 43)
	w = post("/account/services/request", url.Values{"csrf_token": {csrf}, "service_id": {"00000000-0000-7000-8000-000000000001"}, "role_id": {"00000000-0000-7000-8000-000000000002"}})
	if w.Code != 200 || len(f.requests) != 1 || f.requests[0].RoleID != "00000000-0000-7000-8000-000000000002" || !strings.Contains(w.Body.String(), "Request sent") {
		t.Fatal("request not sent:", w.Code, f.requests)
	}
	w = post("/account/services/request", url.Values{"csrf_token": {csrf}, "role_id": {"00000000-0000-7000-8000-000000000002"}, "user_id": {"forged"}})
	if w.Code != 400 || len(f.requests) != 1 {
		t.Fatal("forged form reached the backend:", w.Code)
	}
	w = post("/account/services/withdraw", url.Values{"csrf_token": {csrf}, "request_id": {"00000000-0000-7000-8000-000000000004"}})
	if w.Code != 200 || len(f.withdrawals) != 1 || !strings.Contains(w.Body.String(), "Request withdrawn") {
		t.Fatal("withdrawal not sent:", w.Code, f.withdrawals)
	}
	f.err = &accounts.Error{Code: "state_changed"}
	w = post("/account/services/request", url.Values{"csrf_token": {csrf}, "service_id": {"00000000-0000-7000-8000-000000000001"}, "role_id": {"00000000-0000-7000-8000-000000000002"}})
	if w.Code != 409 || !strings.Contains(w.Body.String(), "changed in the meantime") {
		t.Fatal("conflict not explained:", w.Code)
	}
	f.err = &accounts.Error{Code: "authentication_required"}
	w = post("/account/services/withdraw", url.Values{"csrf_token": {csrf}, "request_id": {"00000000-0000-7000-8000-000000000004"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatal("expired session not sent to sign in:", w.Code)
	}
}
