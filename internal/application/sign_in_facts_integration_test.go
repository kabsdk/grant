package application_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpui"
	"grant/internal/ldapreconcile"
)

// A person's page shows what keeps them from signing in, and an
// administrator can lift a lockout and end every session. The lockouts are
// the ones My account and Management really write.
func TestSignInFactsUnlockAndSignOut(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	admin := as(adminID)
	const password = "correctly-long-user-password"
	patID, plainID := f.user("pat"), f.user("plain")
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"pat": password, "plain": password}, nil); err != nil {
		t.Fatal(err)
	}
	facts := func() application.SignInFacts {
		t.Helper()
		v, err := f.app.PersonSignIn(ctx, patID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := facts(); v.PasswordChosenAt != nil || v.WelcomeSentAt != nil || v.Locks != nil || v.LastSignIn != nil || v.Sessions != 0 {
		t.Fatalf("a new person: %+v", v)
	}

	first, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "pat", Password: password})
	mustAllow(t, "sign in", err)
	if v := facts(); v.LastSignIn == nil || v.LastSignInWhere != "Management" || v.Sessions != 1 {
		t.Fatalf("after signing in: %+v", v)
	}
	// Five wrong passwords lock Management. My account keeps its own lock.
	for range 5 {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "pat", Password: "wrong"}); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatal("wrong password:", err)
		}
	}
	portal := sha256.Sum256([]byte("portal:pat"))
	if _, err := f.pool.Exec(ctx, `INSERT INTO login_throttles(identifier_hash,failed_attempts,last_failed_at,locked_until)
		VALUES($1,7,now(),now()+interval '8 minutes')`, portal[:]); err != nil {
		t.Fatal(err)
	}
	v := facts()
	if len(v.Locks) != 2 || v.Locks[0].Where != "My account" || v.Locks[0].Failures != 7 || v.Locks[1].Where != "Management" || v.Locks[1].Failures != 5 {
		t.Fatalf("locks: %+v", v.Locks)
	}
	if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "pat", Password: password}); err == nil {
		t.Fatal("signed in while locked")
	}

	// Only someone who manages people does it, and never to break-glass.
	_, err = f.app.UnlockSignIn(as(plainID), patID)
	mustForbid(t, "an ordinary person unlocks", err)
	_, err = f.app.EndSessions(as(plainID), patID)
	mustForbid(t, "an ordinary person signs pat out", err)
	if _, err := f.app.UnlockSignIn(admin, adminID); !application.IsKind(err, application.KindConflict) {
		t.Fatal("unlocked break-glass:", err)
	}

	// The handler: the facts, both actions, and the directory's view.
	adminPassword := "correctly-long-local-admin-secret"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	mustAllow(t, "administrator", err)
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	f.group("g_other")
	for _, name := range []string{"g_pat_team", "g_missing"} {
		_, err := f.app.AddUserToGroup(admin, application.UserGroupCommand{UserID: patID, GroupID: f.group(name)})
		mustAllow(t, name, err)
	}
	// The directory lacks g_missing, has g_other too, and a group Grant
	// doesn't know, which doesn't count.
	_, effective, err := f.app.ResolveUserAccess(ctx, patID)
	mustAllow(t, "pat's groups", err)
	inLDAP := []string{"g_not_in_grant", "g_other"}
	for _, g := range effective {
		if g.Name != "g_missing" {
			inLDAP = append(inLDAP, g.Name)
		}
	}
	reads := 0
	directory := func(_ context.Context, kind, username string) (ldapreconcile.AccountEntry, error) {
		reads++
		return ldapreconcile.AccountEntry{DN: "uid=" + username + ",ou=people,dc=example", Found: true, LockAttribute: "nsAccountLock",
			Groups: inLDAP}, nil
	}
	handler, err := httpui.New(f.app, httpui.Config{LDAPAccount: directory})
	if err != nil {
		t.Fatal(err)
	}
	page := uiCall(t, handler, http.MethodGet, "/users/pat", nil, cookie)
	body := page.Body.String()
	for _, want := range []string{"Sign-in locked", "7 wrong passwords", "5 wrong passwords", "Unlock", "1 open session", "Sign out everywhere",
		"Not chosen in Grant", "uid=pat,ou=people,dc=example", "1 missing, 1 extra", "The next sync fixes it", "Allowed"} {
		if !strings.Contains(body, want) {
			t.Fatalf("pat's page lacks %q: status=%d %s", want, page.Code, body)
		}
	}
	// Someone who doesn't manage pat sees neither, and LDAP isn't read.
	_, err = f.app.PersonSignIn(as(plainID), patID)
	mustForbid(t, "an ordinary person reads pat's sign-in", err)
	plainSession, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "plain", Password: password})
	mustAllow(t, "plain signs in", err)
	before := reads
	others := uiCall(t, handler, http.MethodGet, "/users/pat", nil, &http.Cookie{Name: "grant_session", Value: plainSession.Token, Path: "/"})
	if others.Code != http.StatusOK || strings.Contains(others.Body.String(), "wrong passwords") || strings.Contains(others.Body.String(), "ou=people") || reads != before {
		t.Fatalf("someone who doesn't manage pat: status=%d reads=%d %s", others.Code, reads-before, others.Body.String())
	}
	post := func(path string) {
		t.Helper()
		form := url.Values{"csrf_token": {formValue(t, body, "csrf_token")}}
		done := uiCall(t, handler, http.MethodPost, path, form, cookie)
		if done.Code != http.StatusSeeOther || done.Header().Get("Location") != "/users/pat" {
			t.Fatalf("POST %s: status=%d %s", path, done.Code, done.Body.String())
		}
	}
	post("/users/" + patID + "/sign-in/unlock")
	if v := facts(); v.Locks != nil {
		t.Fatalf("still locked: %+v", v.Locks)
	}
	if unlocked, err := f.app.UnlockSignIn(admin, patID); err != nil || unlocked {
		t.Fatal("unlocked twice:", unlocked, err)
	}
	second, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "pat", Password: password})
	mustAllow(t, "sign in after the unlock", err)
	post("/users/" + patID + "/sessions/end")
	for _, token := range []string{first.Token, second.Token} {
		if _, err := f.app.AuthenticateWebSession(ctx, token); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatal("a session outlived Sign out everywhere:", err)
		}
	}
	if ended, err := f.app.EndSessions(admin, patID); err != nil || ended != 0 {
		t.Fatal("ended again:", ended, err)
	}
	if v := facts(); v.Sessions != 0 || v.LastSignIn == nil {
		t.Fatalf("after signing out: %+v", v)
	}
	history, err := f.app.ListEntityHistoryPage(admin, "user", patID, application.Page{Limit: 10})
	mustAllow(t, "history", err)
	var summaries []string
	for _, e := range history.Values {
		summaries = append(summaries, e.Summary)
	}
	joined := strings.Join(summaries, "\n")
	for _, want := range []string{"Signed pat out everywhere; 2 sessions ended.", "Unlocked the sign-in of pat."} {
		if !strings.Contains(joined, want) {
			t.Fatalf("history lacks %q:\n%s", want, joined)
		}
	}

	// When the directory can't be read the page still opens and says so.
	broken, err := httpui.New(f.app, httpui.Config{LDAPAccount: func(context.Context, string, string) (ldapreconcile.AccountEntry, error) {
		return ldapreconcile.AccountEntry{}, errors.New("connection refused")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if page := uiCall(t, broken, http.MethodGet, "/users/pat", nil, cookie); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "t read LDAP now.") {
		t.Fatalf("LDAP down: status=%d %s", page.Code, page.Body.String())
	}

	// Retiring deletes the entry, so a password chosen before it no longer
	// counts once the person is restored.
	if _, err := f.pool.Exec(ctx, `INSERT INTO person_password_operations(user_id,source,state,policy_revision,credential_version,recovery_version,
		created_at,deadline_at,completed_at,result_category) VALUES($1,'change','succeeded',1,1,1,now()-interval '2 hours',now()-interval '1 hour',now()-interval '90 minutes','success')`, patID); err != nil {
		t.Fatal(err)
	}
	if v := facts(); v.PasswordChosenAt == nil {
		t.Fatal("a chosen password isn't shown")
	}
	mustAllow(t, "retire pat", f.setStatus("user", patID, "retired"))
	mustAllow(t, "restore pat", f.setStatus("user", patID, "active"))
	if v := facts(); v.PasswordChosenAt != nil {
		t.Fatalf("a password from before the retirement: %v", v.PasswordChosenAt)
	}
}
