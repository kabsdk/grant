package accounts

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/application"
	"grant/internal/change"
)

// fakeOIDC accepts the code "good" for the nonce it last handed out.
type fakeOIDC struct {
	identity OIDCIdentity
	nonce    string
}

func (f *fakeOIDC) AuthorizationURL(state, nonce, _ string) (string, error) {
	f.nonce = nonce
	return "https://sso.example.test/authorize?state=" + url.QueryEscape(state), nil
}

func (f *fakeOIDC) ExchangeAndVerify(_ context.Context, code, _, nonce string, _ time.Time) (OIDCIdentity, error) {
	if code != "good" || nonce != f.nonce {
		return OIDCIdentity{}, errors.New("rejected")
	}
	return f.identity, nil
}

// With single sign-on, the directory password must not sign anyone in: that
// would skip the provider and everything it asks for. The same password
// still confirms a signed-in person's own password and email changes.
func TestPasswordSignInIsRefusedWithSingleSignOn(t *testing.T) {
	binds := 0
	f := accountSetup(t, verifyFunc(func(_ context.Context, _, password string) error {
		binds++
		if password != currentPassword {
			return errors.New("bind rejected")
		}
		return nil
	}))
	f.config.SignInMethod = "oidc"
	f.service.config = f.config
	f.service.ConfigureOIDC(&fakeOIDC{identity: OIDCIdentity{Issuer: "https://sso.example.test", Subject: "subject-1", Username: "profile_person"}})
	ctx := context.Background()
	pre := f.preauth(t)
	_, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "profile_person", Password: currentPassword, BrowserContext: f.browser(pre.CSRFToken)})
	code(t, err, "mode_disabled")
	var sessions int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM account_sessions WHERE family='account'`).Scan(&sessions); err != nil || sessions != 0 || binds != 0 {
		t.Fatal("the directory password was tried or signed someone in", sessions, binds, err)
	}
	// The refused form is not used up: it still starts single sign-on.
	start, err := f.service.BeginOIDC(ctx, pre.Token, f.browser(pre.CSRFToken))
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := f.service.CompleteOIDC(ctx, start.Correlation, u.Query().Get("state"), "good", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.checkCurrentPassword(ctx, credential.Token, currentPassword, nil); err != nil || binds != 1 {
		t.Fatal("current password not checked for a single sign-on session", binds, err)
	}
	_, err = f.service.checkCurrentPassword(ctx, credential.Token, "wrong", nil)
	code(t, err, "authentication_failed")
}

func TestOIDCSignIn(t *testing.T) {
	f := accountSetup(t, nil)
	provider := &fakeOIDC{identity: OIDCIdentity{Issuer: "https://sso.example.test", Subject: "subject-1", Username: "profile_person"}}
	f.service.ConfigureOIDC(provider)
	ctx := context.Background()
	start := func() (*OIDCStart, string) {
		t.Helper()
		pre := f.preauth(t)
		out, err := f.service.BeginOIDC(ctx, pre.Token, f.browser(pre.CSRFToken))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out.URL)
		if err != nil {
			t.Fatal(err)
		}
		return out, u.Query().Get("state")
	}

	// The first sign-in links the provider identity by the username it reports.
	attempt, state := start()
	credential, err := f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Context(ctx, credential.Token, []p.Family{p.AccountFamily}); err != nil {
		t.Fatal("single sign-on session refused:", err)
	}
	var issuer, subject, method string
	if err = f.pool.QueryRow(ctx, `SELECT oidc_issuer,oidc_subject FROM users WHERE id=$1`, f.userID).Scan(&issuer, &subject); err != nil ||
		issuer != "https://sso.example.test" || subject != "subject-1" {
		t.Fatal("identity not linked", issuer, subject, err)
	}
	if err = f.pool.QueryRow(ctx, `SELECT authentication_method FROM account_sessions WHERE token_hash=$1`, digest(string(credential.Token))).Scan(&method); err != nil || method != "oidc" {
		t.Fatal("session method", method, err)
	}

	// An attempt completes once.
	_, err = f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil)
	code(t, err, "authentication_required")

	// Only in the browser that started it: the correlation cookie must match.
	attempt, state = start()
	other, err := secret()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.service.CompleteOIDC(ctx, other, state, "good", nil)
	code(t, err, "authentication_required")
	// The wrong browser does not use the attempt up.
	if _, err = f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil); err != nil {
		t.Fatal("the right browser was refused:", err)
	}

	// Later sign-ins find the person by subject, whatever username is reported.
	provider.identity.Username = "renamed_at_provider"
	attempt, state = start()
	if _, err = f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil); err != nil {
		t.Fatal("linked subject refused:", err)
	}

	for name, identity := range map[string]OIDCIdentity{
		"another subject for a linked person": {Issuer: "https://sso.example.test", Subject: "subject-2", Username: "profile_person"},
		"unknown person":                      {Issuer: "https://sso.example.test", Subject: "subject-3", Username: "nobody"},
		"administrator":                       {Issuer: "https://sso.example.test", Subject: "subject-4", Username: "administrator"},
	} {
		provider.identity = identity
		attempt, state = start()
		_, err = f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil)
		if err == nil {
			t.Fatal(name, "signed in")
		}
		code(t, err, "authentication_failed")
	}

	provider.identity = OIDCIdentity{Issuer: "https://sso.example.test", Subject: "subject-1", Username: "profile_person"}
	attempt, state = start()
	_, err = f.service.CompleteOIDC(ctx, attempt.Correlation, state, "refused-code", nil)
	code(t, err, "authentication_failed")
}

// An attempt expires with the form it began from, and names it until the
// hourly pruning takes it: the next sign-in page must still get its form.
func TestSignInFormAfterAnAttemptExpiredWithItsForm(t *testing.T) {
	f := accountSetup(t, nil)
	f.service.ConfigureOIDC(&fakeOIDC{identity: OIDCIdentity{Issuer: "https://sso.example.test", Subject: "subject-1", Username: "profile_person"}})
	ctx := context.Background()
	begin := func() (*OIDCStart, string) {
		t.Helper()
		pre := f.preauth(t)
		out, err := f.service.BeginOIDC(ctx, pre.Token, f.browser(pre.CSRFToken))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out.URL)
		if err != nil {
			t.Fatal(err)
		}
		return out, u.Query().Get("state")
	}
	// One attempt completed, one abandoned, and a form that began none.
	attempt, state := begin()
	if _, err := f.service.CompleteOIDC(ctx, attempt.Correlation, state, "good", nil); err != nil {
		t.Fatal(err)
	}
	begin()
	f.preauth(t)
	for _, statement := range []string{
		`UPDATE account_oidc_attempts SET created_at=created_at-interval '1 hour',expires_at=expires_at-interval '1 hour'`,
		`UPDATE account_sessions SET created_at=created_at-interval '1 hour',idle_expires_at=idle_expires_at-interval '1 hour',
		 absolute_expires_at=absolute_expires_at-interval '1 hour' WHERE family='preauthentication'`,
	} {
		if _, err := f.pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	f.preauth(t)
	var named, unnamed int
	if err := f.pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.initiating_session_id=session.id)),
		count(*) FILTER (WHERE NOT EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.initiating_session_id=session.id))
		FROM account_sessions session WHERE family='preauthentication'`).Scan(&named, &unnamed); err != nil {
		t.Fatal(err)
	}
	if named != 2 || unnamed != 1 {
		t.Fatalf("forms named by an attempt %d, others %d; want 2 and the new one", named, unnamed)
	}
}

// Single sign-on links to someone who administers something only within the
// hour after a root owner allows it, and every link tells the person.
// Messages are captured in memory.
func TestOIDCLinksAdministratorsOnlyWhenAllowed(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	if _, err := app.CreateDomain(ctx, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"profile_person"}}); err != nil {
		t.Fatal(err)
	}
	f.service.ConfigureOIDC(&fakeOIDC{identity: OIDCIdentity{Issuer: "https://sso.example.test", Subject: "subject-1", Username: "profile_person"}})
	signIn := func() error {
		t.Helper()
		pre := f.preauth(t)
		out, err := f.service.BeginOIDC(ctx, pre.Token, f.browser(pre.CSRFToken))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.service.CompleteOIDC(ctx, out.Correlation, u.Query().Get("state"), "good", nil)
		return err
	}
	linked := func() bool {
		t.Helper()
		var linked bool
		if err := f.pool.QueryRow(ctx, `SELECT oidc_issuer IS NOT NULL FROM users WHERE id=$1`, f.userID).Scan(&linked); err != nil {
			t.Fatal(err)
		}
		return linked
	}

	code(t, signIn(), "authentication_failed")
	if linked() {
		t.Fatal("a domain owner was linked by username")
	}
	cli := change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
	if _, err := app.AllowOIDCLink(cli, "profile_person"); err != nil {
		t.Fatal(err)
	}
	if err := signIn(); err != nil || !linked() {
		t.Fatal("the allowed link wasn't made:", err)
	}
	if _, err := app.AllowOIDCLink(cli, "profile_person"); !application.IsKind(err, application.KindConflict) {
		t.Fatal("allowed a second link:", err)
	}
	var sent []accountmail.Message
	capture := sendFunc(func(_ context.Context, m accountmail.Message) error { sent = append(sent, m); return nil })
	for range 3 {
		if _, err := store.Step(ctx, capture); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 1 || sent[0].Purpose != accountmail.NoticeOIDCLinked || sent[0].Recipient != "profile@example.test" || sent[0].Link != "" {
		t.Fatalf("link notice: %+v", sent)
	}
}
