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
	"grant/internal/clock"
)

type accountUIBackend struct {
	scannerBackend
	account   p.Account
	operation *p.PasswordOperation
	reads     int
	catalog   p.ServiceCatalog
}

func (b *accountUIBackend) OwnAccount(context.Context, p.Secret) (*p.Account, error) {
	return &b.account, nil
}
func (b *accountUIBackend) GetCurrentEmailVerification(context.Context, p.Secret) (*p.Workflow, error) {
	return nil, nil
}
func (b *accountUIBackend) Services(context.Context, p.Secret) (*p.ServiceCatalog, error) {
	catalog := b.catalog
	catalog.Username = b.account.Username
	return &catalog, nil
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
						"rejected":  "Not changed: it may be one you used before. Choose another.",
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

// The display name is the whole name, so My account shows it as it is and
// the surname in a row of its own, as management does.
func TestAccountShowsTheNameOnce(t *testing.T) {
	b := &accountUIBackend{account: p.Account{Username: "alice", Profile: p.Profile{DisplayName: "Alice Berg", Surname: "Berg", Revision: 2}}}
	r := request("/account")
	r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	New(config(t), b).ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 200 || strings.Contains(body, "Berg Berg") || !strings.Contains(body, "<h1>Alice Berg</h1>") ||
		!strings.Contains(body, `<div class="k">Surname</div><div>Berg</div>`) {
		t.Fatalf("got %d: %s", w.Code, body)
	}
}

type profileConflictBackend struct{ accountUIBackend }

func (b *profileConflictBackend) UpdateOwnProfile(context.Context, p.Secret, p.ProfileUpdate) (*p.Profile, error) {
	return nil, &accounts.Error{Code: "state_changed"}
}

// A name changed elsewhere is said once, by the fields, with the saved name
// and surname apart, and the person's edits stay in the fields.
func TestProfileChangedElsewhereIsSaidOnce(t *testing.T) {
	c := config(t)
	b := &profileConflictBackend{accountUIBackend{account: p.Account{Username: "alice", Profile: p.Profile{DisplayName: "Alice Berg", Surname: "Berg", Revision: 3}}}}
	values := url.Values{"display_name": {"Alice M. Berg"}, "surname": {"Berg"}, "expected_revision": {"2"}, "csrf_token": {strings.Repeat("A", 43)}}
	r := request("/account/profile")
	r.Method = "POST"
	r.Body = io.NopCloser(strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", c.Origin)
	r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	New(c, b).ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != 409 || strings.Count(body, "changed elsewhere") != 1 || !strings.Contains(body, `value="Alice M. Berg"`) ||
		!strings.Contains(body, `<p class="notice bad" role="alert">It was changed elsewhere to <strong>Alice Berg</strong>, surname <strong>Berg</strong>.`) {
		t.Fatalf("got %d: %s", w.Code, body)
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
			for _, want := range []string{"Forgot password won't work for you", "Because you are a member of:", "<li>" + line + "</li>",
				"an email alone can't set your password", "ask your administrator for a reset link"} {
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

// Your access lists every role and group the person holds directly, a role
// from Services with its service and buttons, and a role they have through
// another one with that one's last day.
func TestYourAccessListsEverythingHeld(t *testing.T) {
	b := &accountUIBackend{account: p.Account{Username: "erin", Profile: p.Profile{DisplayName: "Erin", Revision: 1}}}
	h := New(config(t), b)
	overview := func() string {
		t.Helper()
		r := request("/account")
		r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("overview:", w.Code)
		}
		return w.Body.String()
	}
	if body := overview(); !strings.Contains(body, "No access yet. Ask for it in Services.") {
		t.Fatal("empty access not explained")
	}
	b.catalog = p.ServiceCatalog{Services: []p.CatalogService{{ID: "00000000-0000-7000-8000-000000000001", DisplayName: "Jenkins", CanAsk: true, Roles: []p.CatalogRole{
		{ID: "00000000-0000-7000-8000-000000000002", DisplayName: "Jenkins operator", State: "held", EndsOn: "2026-12-12",
			Durations: []p.Duration{{Code: "1m", Label: "1 month"}}, Duration: "1m"},
		{ID: "00000000-0000-7000-8000-000000000003", DisplayName: "Jenkins viewer", State: "held", Through: "Jenkins operator", ThroughEndsOn: "2026-12-12"},
		{ID: "00000000-0000-7000-8000-000000000004", DisplayName: "Jenkins admin", State: "available"},
	}}}, Access: []p.Holding{
		{Kind: "role", ID: "00000000-0000-7000-8000-000000000002", Name: "r_jenkins_operator", DisplayName: "Jenkins operator", EndsOn: "2026-12-12"},
		{Kind: "group", ID: "00000000-0000-7000-8000-000000000005", Name: "g_wiki_edit", DisplayName: "Wiki editors"},
		{Kind: "role", ID: "00000000-0000-7000-8000-000000000006", Name: "r_payroll", DisplayName: "Payroll clerk", EndsOn: "2027-01-31"},
	}}
	body := overview()
	for _, want := range []string{"<th scope=\"col\">Access</th>", "Through Jenkins operator, until 12 Dec 2026", `<td title="g_wiki_edit">Wiki editors</td>`,
		`<td title="r_payroll">Payroll clerk</td>`, ">Ask to keep it longer</a>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Your access lacks %q", want)
		}
	}
	if strings.Count(body, ">Jenkins operator</td>") != 1 || strings.Contains(body, "Jenkins admin") || strings.Contains(body, "No access yet") {
		t.Fatal("Your access repeats a role, lists one not held, or says there is none")
	}
	if strings.Count(body, "Ask to keep it longer") != 1 {
		t.Fatal("a role held through another, or one not from Services, offers to keep it longer")
	}
}

type rotatingBackend struct {
	accountUIBackend
	ends time.Time
}

func (b *rotatingBackend) Rotate(context.Context, p.Secret, p.EmptyMutation) (*p.AccountCredential, error) {
	return &p.AccountCredential{Family: "account", Token: p.Secret(strings.Repeat("B", 42) + "A"), CSRFToken: p.Secret(strings.Repeat("A", 43)), ExpiresAt: p.Time(b.ends.Format(time.RFC3339))}, nil
}

// Stay signed in says until when, instead of reloading the page silently.
func TestStaySignedInSaysUntilWhen(t *testing.T) {
	c := config(t)
	b := &rotatingBackend{accountUIBackend: accountUIBackend{account: p.Account{Username: "person", Email: p.AcceptedEmail{Address: "person@example.test"}, Profile: p.Profile{DisplayName: "A person", Revision: 2}}},
		ends: time.Now().Add(2 * 24 * time.Hour)}
	r := request("/account/session")
	r.Method = "POST"
	r.Body = io.NopCloser(strings.NewReader(url.Values{"csrf_token": {strings.Repeat("A", 43)}}.Encode()))
	r.Header.Set("Origin", c.Origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: cookieNames[p.AccountFamily], Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	New(c, b).ServeHTTP(w, r)
	want := "You stay signed in until " + b.ends.In(clock.Zone()).Format("2 Jan 15:04 MST") + "."
	if w.Code != 200 || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Header().Get("Set-Cookie"), strings.Repeat("B", 42)+"A") {
		t.Fatalf("%d, want %q and the new session: %s", w.Code, want, w.Body.String())
	}
	soon := time.Now().Add(time.Minute)
	if got, want := signedInUntil(p.Time(soon.Format(time.RFC3339))), soon.In(clock.Zone()).Format("15:04 MST"); got != want && got != "tomorrow "+want {
		t.Fatalf("an end in a minute as %q, want %q", got, want)
	}
}
