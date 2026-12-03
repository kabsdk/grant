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
)

type emailBrowserBackend struct {
	Commands
	contexts, cancellations, confirmations, requests int
}

func (b *emailBrowserBackend) ConfirmEmailFromLink(context.Context, p.Secret, p.LimitedProof) error {
	b.confirmations++
	return nil
}

func (*emailBrowserBackend) Ready(context.Context) error { return nil }
func (b *emailBrowserBackend) Context(context.Context, p.Secret, []p.Family) (*p.Context, error) {
	b.contexts++
	return &p.Context{Family: "account", CSRFToken: p.Secret(strings.Repeat("C", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (*emailBrowserBackend) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	return &p.PreauthIssued{Family: "preauthentication", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("C", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (b *emailBrowserBackend) CancelEmailFromLink(context.Context, p.Secret, p.LimitedProof) error {
	b.cancellations++
	return nil
}
func TestCancellationLandingHasNoMutation(t *testing.T) {
	c := config(t)
	backend := &emailBrowserBackend{}
	h := New(c, backend)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/email/cancel-link"))
	if w.Code != 200 || backend.cancellations != 0 || backend.confirmations != 0 || !strings.Contains(w.Body.String(), `action="/email/cancel-link"`) {
		t.Fatal("scanner cancelled or approved email change")
	}
	for _, decision := range []string{"confirm", "cancel", "approve"} {
		r := request("/email/cancel-link")
		r.Method = "POST"
		r = withForm(r, url.Values{"csrf_token": {strings.Repeat("A", 43)}, "token": {strings.Repeat("A", 42) + "E"}, "decision": {decision}})
		r.AddCookie(&http.Cookie{Name: cookieNames[p.PreauthenticationFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if decision == "approve" && w.Code != 400 || decision != "approve" && w.Code != 200 {
			t.Fatal("previous-address decision", decision, w.Code)
		}
	}
	if backend.confirmations != 1 || backend.cancellations != 1 {
		t.Fatal("decision reached the wrong command", backend.confirmations, backend.cancellations)
	}
}

func withForm(r *http.Request, values url.Values) *http.Request {
	r.Body = io.NopCloser(strings.NewReader(values.Encode()))
	r.ContentLength = int64(len(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://accounts.example.test")
	return r
}

func TestEmailFormsRejectExtraFieldsQueriesAndUnavailableMode(t *testing.T) {
	c := config(t)
	backend := &emailBrowserBackend{}
	h := New(c, backend)
	for _, path := range []string{"/email/change", "/email/change/activate", "/email/change/cancel", "/email/change/resend", "/email/cancel-link"} {
		r := request(path)
		r.Method = "POST"
		r = withForm(r, url.Values{"csrf_token": {strings.Repeat("A", 43)}, "user_id": {"forged"}, "token": {strings.Repeat("B", 43)}})
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 400 || backend.cancellations != 0 || backend.requests != 0 {
			t.Fatal("security-field forgery reached command", path, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/email/cancel-link?token="+strings.Repeat("B", 43)))
	if w.Code != 400 || strings.Contains(w.Body.String(), strings.Repeat("B", 43)) {
		t.Fatal("query proof accepted/reflected")
	}
}
