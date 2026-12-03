package accounthttp

import (
	"context"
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

type enrollmentBrowserFixture struct {
	scannerBackend
	proofs, completions int
	state               string
	err                 error
	request             p.PasswordCompletion
}

func (f *enrollmentBrowserFixture) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	return &p.PreauthIssued{Family: "preauthentication", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: p.Time(time.Now().Add(time.Minute).UTC().Format(time.RFC3339))}, nil
}
func (f *enrollmentBrowserFixture) PasswordPolicy(context.Context, p.Secret) (*p.PasswordPolicy, error) {
	return &p.PasswordPolicy{Revision: 2, MinimumLength: 15}, nil
}
func (f *enrollmentBrowserFixture) RedeemEnrollmentProof(context.Context, p.Secret, p.LimitedProof) (*p.EnrollmentCredential, error) {
	f.proofs++
	return &p.EnrollmentCredential{Family: "enrollment", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: p.Time(time.Now().Add(time.Minute).UTC().Format(time.RFC3339))}, nil
}
func (f *enrollmentBrowserFixture) CompleteEnrollment(_ context.Context, _ p.Secret, request p.PasswordCompletion) (*p.PasswordOperation, error) {
	f.completions++
	f.request = request
	if f.err != nil {
		return nil, f.err
	}
	return &p.PasswordOperation{State: f.state, Source: "enrollment", OperationID: "00000000-0000-4000-8000-000000000001"}, nil
}
func TestEnrollmentScannerAndStrictForms(t *testing.T) {
	c := config(t)
	backend := &enrollmentBrowserFixture{state: "succeeded"}
	h := New(c, backend)
	r := request("/enroll")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || backend.proofs != 0 || backend.completions != 0 || strings.Contains(w.Body.String(), "current_password") || !strings.Contains(w.Body.String(), "/enroll/prove") {
		t.Fatal("scanner changed enrollment")
	}
	r = request("/enroll?token=" + strings.Repeat("A", 43))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatal("query token accepted")
	}
	for _, kind := range []string{"complete", "current_password", "forged_target", "origin", "validation", "uncertain"} {
		values := url.Values{"csrf_token": {strings.Repeat("A", 43)}, "expected_policy_revision": {"2"}, "new_password": {" exact enrollment secret password "}, "confirmation": {" exact enrollment secret password "}}
		want := 200
		switch kind {
		case "current_password":
			values.Set("current_password", "old secret")
			want = 400
		case "forged_target":
			values.Set("user_id", "administrator")
			want = 400
		case "origin":
			want = 403
		case "uncertain":
			backend.state = "uncertain"
			want = 202
		case "validation":
			backend.err = &accounts.Error{Code: "password_policy_rejected"}
			want = 422
		}
		before := backend.completions
		r = request("/enroll/complete")
		r.Method = "POST"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", c.Origin)
		if kind == "origin" {
			r.Header.Set("Origin", "https://evil.example.test")
		}
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		r.AddCookie(&http.Cookie{Name: cookieNames[p.EnrollmentFamily], Value: strings.Repeat("A", 43)})
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		backend.err = nil
		if w.Code != want || strings.Contains(w.Body.String(), "secret password") {
			t.Fatalf("unsafe form result %s: %d", kind, w.Code)
		}
		if want == 400 || want == 403 {
			if backend.completions != before {
				t.Fatal("invalid form dispatched")
			}
		} else {
			if backend.request.NewPassword != " exact enrollment secret password " {
				t.Fatal("password bytes changed")
			}
		}
	}
}

func (f *enrollmentBrowserFixture) RedeemRecoveryProof(context.Context, p.Secret, p.LimitedProof) (*p.ResetCredential, error) {
	return nil, &accounts.Error{Code: "proof_invalid_or_expired"}
}

func TestWelcomeUsesTheSharedPasswordPage(t *testing.T) {
	{
		c := config(t)
		backend := &enrollmentBrowserFixture{state: "succeeded"}
		h := New(c, backend)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request("/reset-password"))
		if w.Code != 200 || backend.proofs != 0 || !strings.Contains(w.Body.String(), `action="/reset-password/prove"`) {
			t.Fatal("welcome landing unavailable or consumed proof")
		}
		r := request("/reset-password/prove")
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		values := url.Values{"csrf_token": {strings.Repeat("A", 43)}, "token": {strings.Repeat("A", 43)}}
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		r.AddCookie(&http.Cookie{Name: cookieNames[p.PreauthenticationFamily], Value: strings.Repeat("A", 43)})
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 303 || backend.proofs != 1 || w.Header().Get("Location") != "/reset-password" {
			t.Fatal("welcome proof not redeemed", w.Code)
		}
		r = request("/reset-password")
		r.AddCookie(&http.Cookie{Name: cookieNames[p.EnrollmentFamily], Value: strings.Repeat("A", 43)})
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/reset-password/complete"`) || strings.Contains(w.Body.String(), "current_password") {
			t.Fatal("welcome did not open first-password form")
		}
		for _, length := range []int{65, 1025} {
			password := strings.Repeat("x", length)
			values = url.Values{"csrf_token": {strings.Repeat("A", 43)}, "expected_policy_revision": {"2"}, "new_password": {password}, "confirmation": {password}}
			r = request("/reset-password/complete")
			r.Method = "POST"
			r.Header.Set("Origin", c.Origin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Body = io.NopCloser(strings.NewReader(values.Encode()))
			r.AddCookie(&http.Cookie{Name: cookieNames[p.EnrollmentFamily], Value: strings.Repeat("A", 43)})
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 422 || backend.completions != 0 || !strings.Contains(w.Body.String(), "no more than 64 characters") || strings.Contains(w.Body.String(), password) {
				t.Fatal("oversized welcome password was dispatched or not explained", w.Code)
			}
			if strings.Contains(w.Body.String(), ">Sign in<") || !strings.Contains(w.Body.String(), `href="/reset-password">Try again`) {
				t.Fatal("retryable welcome failure offered more than going back")
			}
		}
		values = url.Values{"csrf_token": {strings.Repeat("A", 43)}, "expected_policy_revision": {"2"}, "new_password": {"welcome Password 9!"}, "confirmation": {"welcome Password 9!"}}
		r = request("/reset-password/complete")
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		r.AddCookie(&http.Cookie{Name: cookieNames[p.EnrollmentFamily], Value: strings.Repeat("A", 43)})
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || backend.completions != 1 || !strings.Contains(w.Body.String(), `href="/login">Sign in`) || strings.Contains(w.Body.String(), ">Try again<") {
			t.Fatal("finished welcome offered more than signing in", w.Code)
		}
	}
}
