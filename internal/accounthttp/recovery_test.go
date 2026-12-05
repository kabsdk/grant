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

type recoveryBrowserFixture struct {
	*loginBackend
	requests, proofs, completions int
	limited                       bool
	err                           error
	state                         string
	request                       p.PasswordCompletion
	link                          p.LinkStatus
}

func (f *recoveryBrowserFixture) LinkStatus(context.Context, p.Secret, p.LimitedProof) (*p.LinkStatus, error) {
	return &f.link, nil
}

func (f *recoveryBrowserFixture) RequestRecovery(context.Context, p.Secret, p.RecoveryRequest) (*p.RecoveryAccepted, error) {
	f.requests++
	if f.limited {
		return nil, &accounts.Error{Code: "rate_limited"}
	}
	return &p.RecoveryAccepted{Message: "If this account is eligible, we have sent instructions."}, nil
}
func (f *recoveryBrowserFixture) RedeemRecoveryProof(context.Context, p.Secret, p.LimitedProof) (*p.ResetCredential, error) {
	f.proofs++
	return &p.ResetCredential{Family: "reset", Token: p.Secret(strings.Repeat("A", 43)), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}, nil
}
func (f *recoveryBrowserFixture) PasswordPolicy(context.Context, p.Secret) (*p.PasswordPolicy, error) {
	return &p.PasswordPolicy{Revision: 2, MinimumLength: 15}, nil
}
func (f *recoveryBrowserFixture) CompleteRecovery(_ context.Context, _ p.Secret, r p.PasswordCompletion) (*p.PasswordOperation, error) {
	f.completions++
	f.request = r
	if f.err != nil {
		return nil, f.err
	}
	return &p.PasswordOperation{State: f.state, Source: "recovery", OperationID: "00000000-0000-4000-8000-000000000001"}, nil
}
func TestRecoveryBrowserScannerFormsAndOutcomes(t *testing.T) {
	c := config(t)
	f := &recoveryBrowserFixture{loginBackend: &loginBackend{}, state: "succeeded"}
	h := New(c, f)
	post := func(path string, values url.Values, family p.Family) *httptest.ResponseRecorder {
		r := request(path)
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		r.AddCookie(&http.Cookie{Name: cookieNames[family], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/reset-password"))
	if w.Code != 200 || f.proofs != 0 || !strings.Contains(w.Body.String(), `class="panel`) || !strings.Contains(w.Body.String(), "/static/account.css") || strings.Contains(w.Body.String(), "current_password") {
		t.Fatal("scanner consumed recovery or page missed shared layout")
	}
	if !strings.Contains(w.Body.String(), `href="/login">Back to sign in`) || strings.Contains(w.Body.String(), "break-glass") {
		t.Fatal("ordinary recovery returned to management instead of the portal")
	}
	limited := request("/reset-password")
	limited.AddCookie(&http.Cookie{Name: cookieNames[p.ResetFamily], Value: strings.Repeat("A", 43)})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, limited)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/reset-password/complete"`) || !strings.Contains(w.Body.String(), `/reset-password/confirmation.js`) {
		t.Fatal("active reset form failed to erase fragments from a later email link")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/reset-password?token="+strings.Repeat("A", 43)))
	if w.Code != 400 {
		t.Fatal("query proof accepted")
	}
	w = post("/forgot-password", url.Values{"csrf_token": {strings.Repeat("A", 43)}, "username": {"unknown_person"}}, p.PreauthenticationFamily)
	if w.Code != 202 || f.requests != 1 || strings.Contains(w.Body.String(), "unknown_person") {
		t.Fatal("enumerable recovery response")
	}
	// Asking again from this page would send nothing, so it only leads back.
	onlyBack := func(body string) bool {
		return strings.Count(body, "<a ") == 1 && strings.Contains(body, `<a class="button full" href="/login">Back to sign in</a>`)
	}
	if !onlyBack(w.Body.String()) || !strings.Contains(w.Body.String(), `<p class="hint">Nothing within a few minutes? Ask your administrator for a reset link.</p>`) {
		t.Fatal("the accepted request offered more than going back to sign in, or no way on if nothing arrives")
	}
	f.limited = true
	w = post("/forgot-password", url.Values{"csrf_token": {strings.Repeat("A", 43)}, "username": {"unknown_person"}}, p.PreauthenticationFamily)
	if w.Code != 429 || w.Header().Get("Retry-After") != "900" || !strings.Contains(w.Body.String(), "<h1>Too many requests</h1>") ||
		!strings.Contains(w.Body.String(), "Your network asked for too many reset links.") || !onlyBack(w.Body.String()) || strings.Contains(w.Body.String(), "unknown_person") {
		t.Fatal("an address over its limit wasn't told so, or was offered another request")
	}
	f.limited = false
	w = post("/reset-password/prove", url.Values{"csrf_token": {strings.Repeat("A", 43)}, "token": {strings.Repeat("A", 43)}}, p.PreauthenticationFamily)
	if w.Code != 303 || f.proofs != 1 || w.Header().Get("Location") != "/reset-password" {
		t.Fatal("proof continuation")
	}
	for _, state := range []string{"succeeded", "uncertain"} {
		f.state = state
		values := url.Values{"csrf_token": {strings.Repeat("A", 43)}, "new_password": {" exact recovery new password "}, "confirmation": {" exact recovery new password "}, "expected_policy_revision": {"2"}}
		for _, extra := range []string{"current_password", "user_id", "actor", "operation_id"} {
			values.Set(extra, "forged")
			before := f.completions
			w = post("/reset-password/complete", values, p.ResetFamily)
			if w.Code != 400 || f.completions != before {
				t.Fatal("unexpected recovery field reached backend", extra)
			}
			values.Del(extra)
		}
		w = post("/reset-password/complete", values, p.ResetFamily)
		want := 200
		if state == "uncertain" {
			want = 202
		}
		if w.Code != want || f.request.NewPassword != " exact recovery new password " || strings.Contains(w.Body.String(), "00000000-") || strings.Contains(w.Body.String(), "Operation reference") || strings.Contains(w.Body.String(), "exact recovery") {
			t.Fatal("password bytes, internal reference or result leaked")
		}
		cleared := false
		for _, cookie := range w.Result().Cookies() {
			if cookie.Name == cookieNames[p.ResetFamily] && cookie.MaxAge < 0 {
				cleared = true
			}
		}
		if !cleared {
			t.Fatal("reset cookie retained after claim")
		}
	}
}
func TestRecoveryLinkStatusAndSingleSignIn(t *testing.T) {
	c := config(t)
	f := &recoveryBrowserFixture{loginBackend: &loginBackend{}, state: "succeeded"}
	h := New(c, f)
	post := func(path string, values url.Values, family p.Family) *httptest.ResponseRecorder {
		r := request(path)
		r.Method = "POST"
		r.Header.Set("Origin", c.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8")
		r.Body = io.NopCloser(strings.NewReader(values.Encode()))
		if family != "" {
			r.AddCookie(&http.Cookie{Name: cookieNames[family], Value: strings.Repeat("A", 43)})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/reset-password"))
	if !strings.Contains(w.Body.String(), `id="link-status"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") {
		t.Fatal("link page cannot check and explain its link")
	}
	check := url.Values{"csrf_token": {strings.Repeat("A", 43)}, "token": {strings.Repeat("A", 43)}}
	for status, want := range map[p.LinkStatus]string{
		{Purpose: "recovery", State: "valid"}:     "",
		{Purpose: "enrollment", State: "valid"}:   "",
		{Purpose: "recovery", State: "used"}:      "This reset link has already been used.",
		{Purpose: "recovery", State: "expired"}:   "This reset link has expired.",
		{Purpose: "enrollment", State: "used"}:    "This link has already been used.",
		{Purpose: "enrollment", State: "expired"}: "This link has expired.",
		{Purpose: "", State: "invalid"}:           "This link no longer works.",
	} {
		f.link = status
		w = post("/reset-password/status", check, p.PreauthenticationFamily)
		if w.Code != 200 || !strings.HasPrefix(w.Body.String(), want) || want == "" && w.Body.Len() != 0 {
			t.Fatalf("%v explained as %q", status, w.Body.String())
		}
		// Only a used welcome link offers Sign in and Forgot password.
		if used := w.Header().Get("Link-State") == "used"; used != (status == p.LinkStatus{Purpose: "enrollment", State: "used"}) {
			t.Fatalf("%v: Link-State %q", status, w.Header().Get("Link-State"))
		}
	}
	// The welcome page checks its link too, and has the way on from a used one.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/enroll"))
	if body := w.Body.String(); !strings.Contains(body, `id="link-status"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") ||
		!strings.Contains(body, `<div class="row" id="link-used" hidden><a class="button" href="/login">Sign in</a><a class="button secondary" href="/forgot-password">Forgot password</a></div>`) ||
		!strings.Contains(body, "<title>Set your password · My account</title>") {
		t.Fatal("welcome page cannot explain a used link")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, request("/enroll/confirmation.js"))
	if !strings.Contains(w.Body.String(), `fetch("/reset-password/status"`) {
		t.Fatal("welcome page does not check its link")
	}
	f.link = p.LinkStatus{Purpose: "recovery", State: "used"}
	if w = post("/reset-password/status", check, ""); w.Body.Len() != 0 {
		t.Fatal("link checked without a sign-in page cookie")
	}
	if f.proofs != 0 {
		t.Fatal("checking a link used it")
	}
	w = post("/reset-password/complete", url.Values{"csrf_token": {strings.Repeat("A", 43)}, "new_password": {"reset Password 9!"}, "confirmation": {"reset Password 9!"}, "expected_policy_revision": {"2"}}, p.ResetFamily)
	if w.Code != 200 || strings.Count(w.Body.String(), `href="/login"`) != 1 || !strings.Contains(w.Body.String(), `<a class="button full" href="/login">Sign in</a>`) || strings.Contains(w.Body.String(), "Ask for a new link") {
		t.Fatal("finished reset offered more than signing in")
	}
}

// A password the directory refused is explained on the same form, which the
// link's new session keeps open for another.
func TestRefusedResetPasswordKeepsTheForm(t *testing.T) {
	c := config(t)
	id := p.ID("00000000-0000-4000-8000-000000000001")
	resumed := &p.ResetCredential{Family: "reset", Token: p.Secret(strings.Repeat("B", 42) + "A"), CSRFToken: p.Secret(strings.Repeat("C", 43)), ExpiresAt: "2099-01-01T00:00:00Z"}
	f := &recoveryBrowserFixture{loginBackend: &loginBackend{}, err: &accounts.Error{Code: "password_policy_rejected", OperationID: &id, Resumed: resumed}}
	r := request("/reset-password/complete")
	r.Method = "POST"
	r.Header.Set("Origin", c.Origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Body = io.NopCloser(strings.NewReader(url.Values{"csrf_token": {strings.Repeat("A", 43)}, "new_password": {"used before Password 9!"}, "confirmation": {"used before Password 9!"}, "expected_policy_revision": {"2"}}.Encode()))
	r.AddCookie(&http.Cookie{Name: cookieNames[p.ResetFamily], Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	New(c, f).ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 422 || !strings.Contains(body, "Not changed: it may be one you used before. Choose another.") || !strings.Contains(body, `action="/reset-password/complete"`) ||
		!strings.Contains(body, `value="`+strings.Repeat("C", 43)+`"`) || strings.Contains(body, "used before Password 9!") {
		t.Fatal("refused password:", w.Code)
	}
	var kept bool
	for _, cookie := range w.Result().Cookies() {
		kept = kept || cookie.Name == cookieNames[p.ResetFamily] && cookie.Value == strings.Repeat("B", 42)+"A"
	}
	if !kept {
		t.Fatal("the link's new session wasn't kept")
	}
}
