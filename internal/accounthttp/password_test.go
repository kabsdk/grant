package accounthttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
)

type passwordBrowserFixture struct {
	scannerBackend
	request p.PasswordChange
	err     error
	state   string
	calls   int
}

func (f *passwordBrowserFixture) ChangePassword(_ context.Context, _ p.Secret, r p.PasswordChange) (*p.PasswordOperation, error) {
	f.request = r
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return &p.PasswordOperation{State: f.state, OperationID: "00000000-0000-4000-8000-000000000001", BrowserSessionsRevoked: true}, nil
}
func TestPasswordBrowserRequiresCurrentAndNeverReflectsSecrets(t *testing.T) {
	{
		for _, kind := range []string{"success", "uncertain", "validation", "directory_rejected", "transport", "forged"} {
			t.Run(kind, func(t *testing.T) {
				c := config(t)
				backend := &passwordBrowserFixture{state: "succeeded"}
				status := 200
				id := p.ID("00000000-0000-4000-8000-000000000001")
				switch kind {
				case "uncertain":
					backend.state = "uncertain"
					status = 202
				case "validation":
					backend.err = &accounts.Error{Code: "password_policy_rejected"}
					status = 422
				case "directory_rejected":
					backend.err = &accounts.Error{Code: "password_policy_rejected", OperationID: &id}
					status = 422
				case "transport":
					backend.err = errors.New("database unavailable")
					status = 503
				case "forged":
					status = 400
				}
				values := url.Values{"current_password": {" old exact secret "}, "new_password": {"new long secret password"}, "confirmation": {"new long secret password"}, "expected_policy_revision": {"2"}, "csrf_token": {strings.Repeat("A", 43)}}
				if kind == "forged" {
					values.Set("user_id", "administrator")
				}
				r := request("/account/password")
				r.Method = "POST"
				r.Body = io.NopCloser(strings.NewReader(values.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", c.Origin)
				r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
				w := httptest.NewRecorder()
				New(c, backend).ServeHTTP(w, r)
				if w.Code != status {
					t.Fatalf("got %d want %d", w.Code, status)
				}
				if body := w.Body.String(); strings.Contains(body, "API token") || kind == "directory_rejected" && !strings.Contains(body, "Not changed: it may be one you used before.") {
					t.Fatal("password result talks about API tokens, or a refused password isn't explained")
				}
				for _, secret := range []string{"old exact secret", "new long secret password"} {
					if strings.Contains(w.Body.String(), secret) {
						t.Fatal("password reflected")
					}
				}
				if kind == "forged" {
					if backend.calls != 0 {
						t.Fatal("forged field dispatched")
					}
				} else if backend.request.CurrentPassword != " old exact secret " {
					t.Fatal("current password replaced or trimmed")
				}
				cleared := false
				for _, cookie := range w.Result().Cookies() {
					if cookie.Name == cookieNames[p.AccountFamily] && cookie.MaxAge < 0 {
						cleared = true
					}
				}
				if cleared != (kind == "success" || kind == "uncertain" || kind == "directory_rejected") {
					t.Fatal("wrong browser revocation display")
				}
			})
		}
	}
}
