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

type accountUIBackend struct {
	scannerBackend
	account   p.Account
	operation *p.PasswordOperation
	reads     int
}

func (b *accountUIBackend) OwnAccount(context.Context, p.Secret) (*p.Account, error) {
	return &b.account, nil
}
func (b *accountUIBackend) GetCurrentEmailVerification(context.Context, p.Secret) (*p.Workflow, error) {
	return nil, nil
}
func (b *accountUIBackend) Services(context.Context, p.Secret) (*p.ServiceCatalog, error) {
	return &p.ServiceCatalog{Username: b.account.Username}, nil
}
func (b *accountUIBackend) LatestOwnPasswordOperation(context.Context, p.Secret) (*p.PasswordOperation, error) {
	b.reads++
	if b.operation == nil {
		return nil, &accounts.Error{Code: "not_found"}
	}
	return b.operation, nil
}

func TestAccountActionsHaveFocusedFormsAndAutomaticPasswordStatus(t *testing.T) {
	for _, state := range []string{"", "succeeded", "rejected", "claimed", "writing", "uncertain", "resolved"} {
		t.Run(state, func(t *testing.T) {
			c := config(t)
			b := &accountUIBackend{account: p.Account{Username: "person", Email: p.AcceptedEmail{Address: "person@example.test"}, Profile: p.Profile{DisplayName: "A person", Revision: 2}, Actions: []string{"change_password", "change_email"}, PasswordPolicy: p.PasswordPolicy{Revision: 2, MinimumLength: 15, MaximumLength: 128}}}
			if state != "" {
				b.operation = &p.PasswordOperation{State: state, OperationID: "00000000-0000-4000-8000-000000000001"}
			}
			h := New(c, b)
			for path, action := range map[string]string{"/account": "", "/account/profile": "/account/profile", "/account/email": "/email/change", "/account/password": "/account/password"} {
				r := request(path)
				r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				body := w.Body.String()
				if w.Code != 200 || !strings.Contains(body, `href="/static/account.css"`) || !strings.Contains(body, "</html>") {
					t.Fatalf("page %s failed: %d %s", path, w.Code, body)
				}
				for _, unwanted := range []string{"Operation reference", "operation_id", "Check a password operation", "00000000-0000-4000-8000-000000000001", "Directory update:", "UTF-8 bytes", "relay"} {
					if strings.Contains(body, unwanted) {
						t.Fatalf("technical UI leaked on %s: %s", path, unwanted)
					}
				}
				if path == "/account" {
					for _, target := range []string{"profile", "email", "password"} {
						if !strings.Contains(body, `href="/account/`+target+`"`) || strings.Contains(body, `action="/account/`+target+`"`) {
							t.Fatal("overview did not link to a focused action", target)
						}
					}
				} else {
					blocked := path == "/account/password" && (state == "claimed" || state == "writing")
					if strings.Contains(body, `action="`+action+`"`) == blocked {
						t.Fatalf("wrong form availability for %s / %s", path, state)
					}
					if !blocked && !strings.Contains(body, ">Cancel</a>") {
						t.Fatal("focused form has no cancel action")
					}
				}
				if state != "" && (path == "/account" || path == "/account/password") {
					message := map[string]string{
						"succeeded": "Your last password update completed",
						"rejected":  "Your password is unchanged",
						"claimed":   "Wait a moment before trying another change",
						"writing":   "Wait a moment before trying another change",
						"uncertain": "If your new password doesn’t work",
						"resolved":  "If your new password doesn’t work",
					}[state]
					if !strings.Contains(body, message) {
						t.Fatal("latest result not shown automatically")
					}
				}
			}
			if b.reads != 4 {
				t.Fatal("account did not retrieve the latest owned result on each page")
			}
		})
	}
}

func TestPendingEmailHasOneClearNextStep(t *testing.T) {
	for _, ready := range []bool{false, true} {
		c := config(t)
		state := "pending"
		if ready {
			state = "ready"
		}
		b := &accountUIBackend{account: p.Account{Actions: []string{"change_email"}, PendingEmail: &p.Workflow{Purpose: "email_change", State: state, Address: "next@example.test", RequestID: "00000000-0000-4000-8000-000000000001", MailStatus: "retrying"}}}
		r := request("/account/email")
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		New(c, b).ServeHTTP(w, r)
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, `action="/email/change"`) || !strings.Contains(body, `action="/email/change/cancel"`) {
			t.Fatal("pending change showed a competing new request")
		}
		if strings.Contains(body, `action="/email/change/activate"`) != ready || strings.Contains(body, `action="/email/change/resend"`) == ready {
			t.Fatal("email next step did not follow confirmed address")
		}
		if strings.Contains(body, "retrying") || strings.Contains(body, "Request:") {
			t.Fatal("raw email state leaked")
		}
	}
}

func TestUnavailableAccountActions(t *testing.T) {
	c := config(t)
	b := &accountUIBackend{}
	h := New(c, b)
	for _, path := range []string{"/account/profile", "/account/email", "/account/password"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(path))
		if w.Code != 303 || w.Header().Get("Location") != "/login" {
			t.Fatal("focused page bypassed sign-in")
		}
	}
	for _, path := range []string{"/account/email", "/account/password"} {
		r := request(path)
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), `type="password"`) || strings.Contains(w.Body.String(), `action="/email/change"`) {
			t.Fatal("disabled action exposed a mutation form")
		}
	}
}

type profileRefusingBackend struct {
	accountUIBackend
	saved p.ProfileUpdate
}

func (b *profileRefusingBackend) UpdateOwnProfile(_ context.Context, _ p.Secret, r p.ProfileUpdate) (*p.Profile, error) {
	b.saved = r
	return nil, &accounts.Error{Code: "invalid_request"}
}

// People can't see an invisible character in the field they pasted into, so
// the profile form names them when the name rules refuse a save.
func TestRefusedProfileSaysInvisibleCharactersAreNotAllowed(t *testing.T) {
	c := config(t)
	b := &profileRefusingBackend{accountUIBackend: accountUIBackend{account: p.Account{Username: "person", Profile: p.Profile{DisplayName: "A person", Revision: 2}}}}
	values := url.Values{"display_name": {"A person\u202e"}, "surname": {""}, "expected_revision": {"2"}, "csrf_token": {strings.Repeat("A", 43)}}
	r := request("/account/profile")
	r.Method = "POST"
	r.Body = io.NopCloser(strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", c.Origin)
	r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	New(c, b).ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "without invisible characters such as zero-width spaces or text direction controls") {
		t.Fatalf("got %d: %s", w.Code, w.Body.String())
	}
	if b.saved.DisplayName != values.Get("display_name") {
		t.Fatal("the form did not reach the command, which applies the name rules")
	}
}

// A person for whom self-service password reset is off reads, before they
// need it, which groups turn it off, how they are in them, and whom to ask.
func TestAccountExplainsWhyForgotPasswordIsOff(t *testing.T) {
	c := config(t)
	line := "System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"
	for _, blocked := range []bool{false, true} {
		b := &accountUIBackend{account: p.Account{Username: "person", Email: p.AcceptedEmail{Address: "person@example.test"}, Profile: p.Profile{DisplayName: "A person", Revision: 2},
			Actions: []string{"change_password", "verify_email"}, PasswordPolicy: p.PasswordPolicy{Revision: 2, MinimumLength: 15, MaximumLength: 128}}}
		if blocked {
			b.account.PasswordResetBlockedBy = []string{line}
		}
		for _, path := range []string{"/account", "/account/password"} {
			r := request(path)
			r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
			w := httptest.NewRecorder()
			New(c, b).ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != 200 {
				t.Fatalf("%s: %d", path, w.Code)
			}
			for _, want := range []string{"Self-service password reset is turned off for your account, because you are a member of:", "<li>" + line + "</li>",
				"ask a Grant administrator to make you a reset link"} {
				if strings.Contains(body, want) != blocked {
					t.Fatalf("%s blocked=%v: %q shown=%v: %s", path, blocked, want, !blocked, body)
				}
			}
			if path == "/account" && strings.Contains(body, "so you can reset a forgotten password yourself") == blocked {
				t.Fatalf("blocked=%v: the address hint promises a reset: %s", blocked, body)
			}
		}
	}
}
