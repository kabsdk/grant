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

type scannerBackend struct {
	Commands
	proofs, links int
	outcome       string
	err           error
}

func (*scannerBackend) CreatePreauthentication(context.Context, p.PreauthRequest) (*p.PreauthIssued, error) {
	return &p.PreauthIssued{Family: "preauthentication", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (s *scannerBackend) VerifyEmailFromLink(context.Context, p.Secret, p.LimitedProof) (string, error) {
	s.links++
	return s.outcome, s.err
}

func (*scannerBackend) Ready(context.Context) error { return nil }
func (*scannerBackend) RequestNav(context.Context, p.Secret) (*p.RequestNav, error) {
	return &p.RequestNav{Username: "person"}, nil
}
func (*scannerBackend) Requests(context.Context, p.Secret, p.RequestQuery) (*p.RequestList, error) {
	return &p.RequestList{}, nil
}
func (*scannerBackend) Context(context.Context, p.Secret, []p.Family) (*p.Context, error) {
	return &p.Context{Family: "account", CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (s *scannerBackend) RecordMailboxProof(context.Context, p.Secret, p.EmailProof) (*p.Workflow, error) {
	s.proofs++
	return nil, nil
}

func TestVerificationGETScannersDoNotRedeemOrExposeProofs(t *testing.T) {
	c := config(t)
	backend := &scannerBackend{}
	h := New(c, backend)
	for _, signedIn := range []bool{false, true} {
		r := request("/email/confirm")
		if signedIn {
			r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || backend.proofs != 0 || backend.links != 0 || w.Header().Get("Referrer-Policy") != "same-origin" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
			t.Fatal("scanner redeemed proof or missing landing-page protection")
		}
		if signedIn && !strings.Contains(w.Body.String(), "Confirm email address") || !signedIn && !strings.Contains(w.Body.String(), "Sign in to the account") {
			t.Fatal("email-change confirmation or sign-in instructions did not render")
		}
		if !strings.Contains(w.Body.String(), `id="mail-check"`) || !strings.Contains(w.Body.String(), `id="mail-confirm"`) || !strings.Contains(w.Body.String(), "Email address confirmed") ||
			!strings.Contains(w.Body.String(), `href="/login">Back to sign in`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
			t.Fatal("verification page did not render")
		}
	}
	for _, path := range []string{"/email/confirm?token=" + strings.Repeat("B", 43), "/email/confirm?next=https://attacker.example"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(path))
		if w.Code != 400 || strings.Contains(w.Body.String(), strings.Repeat("B", 43)) {
			t.Fatal("token query accepted or reflected")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/email/confirmation.js"))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "replaceState") || strings.Contains(w.Body.String(), "localStorage") {
		t.Fatal("fragment not removed from history")
	}
	// Only the button may send the link, so opening the page confirms nothing.
	script := w.Body.String()
	if click, send := strings.Index(script, `addEventListener("click"`), strings.Index(script, `fetch("/email/confirm/link"`); click < 0 || send < click {
		t.Fatal("the page checks the link without a button press")
	}
}

func TestEmailLinkCheckVerifiesWithoutSigningIn(t *testing.T) {
	c := config(t)
	backend := &scannerBackend{}
	h := New(c, backend)
	check := func(cookie bool) string {
		t.Helper()
		r := request("/email/confirm/link")
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = io.NopCloser(strings.NewReader(url.Values{"csrf_token": {strings.Repeat("A", 43)}, "token": {strings.Repeat("A", 43)}}.Encode()))
		if cookie {
			r.AddCookie(&http.Cookie{Name: cookieNames[p.PreauthenticationFamily], Value: strings.Repeat("A", 43)})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	for outcome, want := range map[string]string{"verified": "verified", "verified_reset": "verified_reset", "sign_in": "sign_in", "used": "already been used", "expired": "has expired", "invalid": "no longer valid"} {
		backend.outcome = outcome
		if got := check(true); !strings.Contains(got, want) {
			t.Fatalf("%s explained as %q", outcome, got)
		}
	}
	backend.err = &accounts.Error{Code: "email_in_use"}
	if got := check(true); !strings.Contains(got, "already belongs to another account") {
		t.Fatalf("a taken address explained as %q", got)
	}
	backend.err = nil
	before := backend.links
	if got := check(false); !strings.Contains(got, "Reload") || backend.links != before {
		t.Fatal("link checked without a page session:", got)
	}
}
