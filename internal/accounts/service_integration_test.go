package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"grant/internal/accountconfig"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	grantpostgres "grant/internal/postgres"
	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type verifyFunc func(context.Context, string, string) error

func (v verifyFunc) VerifyPassword(ctx context.Context, username, password string) error {
	return v(ctx, username, password)
}

type accountFixture struct {
	pool    *pgxpool.Pool
	service *Service
	userID  string
	config  accountconfig.Config
}

func accountSetup(t *testing.T, verifier PasswordVerifier) accountFixture {
	t.Helper()
	databaseURL := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	var database string
	if err = admin.QueryRow(ctx, `SELECT current_database()`).Scan(&database); err != nil || !strings.HasSuffix(database, "_test") {
		admin.Close(ctx)
		t.Fatal("requires disposable _test database")
	}
	name := "grant_profile_" + strings.ReplaceAll(string(p.CorrelationID()), "-", "") + "_test"
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, `CREATE DATABASE `+quoted); err != nil {
		admin.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := admin.Exec(ctx, `DROP DATABASE `+quoted+` WITH (FORCE)`)
		admin.Close(ctx)
		if err != nil {
			t.Error(err)
		}
	})
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path = "/" + name
	databaseURL = parsed.String()
	if err = grantpostgres.Migrate(ctx, databaseURL); err != nil {
		t.Fatal(err)
	}
	pool, err := NewPool(ctx, databaseURL, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	c := accountconfig.Config{SignInMethod: "ldap", Origin: "https://accounts.example.test"}
	if _, err = pool.Exec(ctx, `UPDATE account_sign_in_state SET method='ldap',revision=revision+1`); err != nil {
		t.Fatal(err)
	}
	var uid string
	if err = pool.QueryRow(ctx, `INSERT INTO users(username,display_name,surname,email,uid_number,home_directory)
		VALUES('profile_person','Profile person','Person','profile@example.test',30001,'/home/profile_person') RETURNING id::text`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if verifier == nil {
		verifier = verifyFunc(func(_ context.Context, username, password string) error {
			if password != "  é 🔑 � correct  " {
				return errors.New("bind rejected")
			}
			return nil
		})
	}
	service, err := New(ctx, pool, c, verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	return accountFixture{pool: pool, service: service, userID: uid, config: c}
}
func (f accountFixture) preauth(t *testing.T) *p.PreauthIssued {
	t.Helper()
	out, err := f.service.CreatePreauthentication(context.Background(), p.PreauthRequest{Origin: f.config.Origin})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func (f accountFixture) browser(csrf p.Secret) p.BrowserContext {
	return p.BrowserContext{Origin: f.config.Origin, CSRFToken: csrf}
}
func (f accountFixture) login(t *testing.T) *p.AccountCredential {
	t.Helper()
	pre := f.preauth(t)
	out, err := f.service.LoginLDAP(context.Background(), pre.Token, p.LDAPSignIn{Username: "profile_person", Password: "  é 🔑 � correct  ", BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func code(t *testing.T, err error, want string) {
	t.Helper()
	var safe *Error
	if !errors.As(err, &safe) || safe.Code != want {
		t.Fatalf("got %v, want %s", err, want)
	}
}

func TestIssuedAccountSessionProfileRotationAndAudit(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	pre := f.preauth(t)
	credential, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "profile_person", Password: "  é 🔑 � correct  ", BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	if credential.Token == pre.Token || credential.CSRFToken == pre.CSRFToken {
		t.Fatal("authentication retained preauth authority")
	}
	_, err = f.service.Context(ctx, pre.Token, []p.Family{p.PreauthenticationFamily})
	code(t, err, "authentication_required")
	_, err = f.service.Context(ctx, credential.Token, []p.Family{p.PreauthenticationFamily, p.ResetFamily})
	code(t, err, "authentication_required")
	account, err := f.service.OwnAccount(ctx, credential.Token)
	if err != nil {
		t.Fatal(err)
	}
	if len(account.Actions) != 1 || account.Actions[0] != "update_profile" || account.Email.Verified || account.PendingEmail != nil {
		t.Fatal("unfinished capabilities enabled")
	}
	before, err := accountstate.Read(ctx, f.pool, f.userID, false)
	if err != nil {
		t.Fatal(err)
	}
	request := p.ProfileUpdate{DisplayName: "<script>é 名</script>", Surname: "O'Connor", ExpectedRevision: account.Profile.Revision, BrowserContext: f.browser(credential.CSRFToken)}
	_, err = f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: "bad\nname", Surname: "Person", ExpectedRevision: account.Profile.Revision, BrowserContext: f.browser(credential.CSRFToken)})
	code(t, err, "invalid_request")
	saved, err := f.service.UpdateOwnProfile(ctx, credential.Token, request)
	if err != nil || saved.Revision != request.ExpectedRevision+1 {
		t.Fatalf("save: %+v %v", saved, err)
	}
	_, err = f.service.UpdateOwnProfile(ctx, credential.Token, request)
	code(t, err, "state_changed")
	after, err := accountstate.Read(ctx, f.pool, f.userID, false)
	if err != nil || before != after {
		t.Fatal("profile invalidated security state")
	}
	var events int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events event JOIN audit_event_entities entity ON entity.audit_event_id=event.id
		WHERE event.event_type='account_profile.updated' AND event.source='account' AND event.actor_user_id=$1
		AND event.credential_type='account_session' AND entity.entity_id=$1 AND NOT event.payload::text LIKE '%script%'`, f.userID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("audit missing: %d %v", events, err)
	}
	var absolute time.Time
	if err = f.pool.QueryRow(ctx, `SELECT absolute_expires_at FROM account_sessions WHERE token_hash=$1`, digest(string(credential.Token))).Scan(&absolute); err != nil {
		t.Fatal(err)
	}
	rotated, err := f.service.Rotate(ctx, credential.Token, p.EmptyMutation{BrowserContext: f.browser(credential.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.service.Context(ctx, credential.Token, []p.Family{p.AccountFamily})
	code(t, err, "authentication_required")
	var afterAbsolute time.Time
	if err = f.pool.QueryRow(ctx, `SELECT absolute_expires_at FROM account_sessions WHERE token_hash=$1`, digest(string(rotated.Token))).Scan(&afterAbsolute); err != nil || !absolute.Equal(afterAbsolute) {
		t.Fatal("rotation extended absolute expiry")
	}
	if err = f.service.Logout(ctx, rotated.Token, p.EmptyMutation{BrowserContext: f.browser(rotated.CSRFToken)}); err != nil {
		t.Fatal(err)
	}
	_, err = f.service.OwnAccount(ctx, rotated.Token)
	code(t, err, "authentication_required")
}

func TestContextNeverExtendsExpiryAndSessionsFailClosed(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	var before, after time.Time
	if err := f.pool.QueryRow(ctx, `SELECT idle_expires_at FROM account_sessions WHERE token_hash=$1`, digest(string(credential.Token))).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Context(ctx, credential.Token, []p.Family{p.AccountFamily}); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT idle_expires_at FROM account_sessions WHERE token_hash=$1`, digest(string(credential.Token))).Scan(&after); err != nil || !before.Equal(after) {
		t.Fatal("context slid expiry")
	}
	for _, scenario := range []string{"idle", "absolute", "lifecycle", "password", "configuration"} {
		credential = f.login(t)
		switch scenario {
		case "idle":
			_, err := f.pool.Exec(ctx, `UPDATE account_sessions SET created_at=clock_timestamp()-interval '2 hours',idle_expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest(string(credential.Token)))
			if err != nil {
				t.Fatal(err)
			}
		case "absolute":
			_, err := f.pool.Exec(ctx, `UPDATE account_sessions SET created_at=clock_timestamp()-interval '9 hours',idle_expires_at=clock_timestamp()-interval '1 second',absolute_expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, digest(string(credential.Token)))
			if err != nil {
				t.Fatal(err)
			}
		case "lifecycle":
			for _, status := range []string{"disabled", "active"} {
				if _, err := f.pool.Exec(ctx, `UPDATE users SET status=$2 WHERE id=$1`, f.userID, status); err != nil {
					t.Fatal(err)
				}
			}
		case "password":
			if _, err := f.pool.Exec(ctx, `SELECT grant_invalidate_account($1,'password')`, f.userID); err != nil {
				t.Fatal(err)
			}
		case "configuration":
			if _, err := f.pool.Exec(ctx, `UPDATE account_sign_in_state SET revision=revision+1`); err != nil {
				t.Fatal(err)
			}
		}
		_, err := f.service.Context(ctx, credential.Token, []p.Family{p.AccountFamily})
		code(t, err, "authentication_required")
		_, err = f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: "Changed", ExpectedRevision: 1, BrowserContext: f.browser(credential.CSRFToken)})
		code(t, err, "authentication_required")
	}
}

func TestLoginEligibilityCSRFReplayAndOneConnectionFailure(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	pre := f.preauth(t)
	request := p.LDAPSignIn{Username: "profile_person", Password: "wrong", BrowserContext: f.browser(pre.CSRFToken)}
	for i := 0; i < 5; i++ {
		_, err := f.service.LoginLDAP(ctx, pre.Token, request)
		code(t, err, "authentication_failed")
	}
	request.Password = "  é 🔑 � correct  "
	_, err := f.service.LoginLDAP(ctx, pre.Token, request)
	code(t, err, "temporarily_locked")
	if _, err = f.pool.Exec(ctx, `DELETE FROM login_throttles`); err != nil {
		t.Fatal(err)
	}
	request.BrowserContext.CSRFToken = csrf(pre.Token, p.AccountFamily)
	_, err = f.service.LoginLDAP(ctx, pre.Token, request)
	code(t, err, "csrf_invalid")
	request.BrowserContext = f.browser(pre.CSRFToken)
	request.BrowserContext.Origin = "https://attacker.example"
	_, err = f.service.LoginLDAP(ctx, pre.Token, request)
	code(t, err, "origin_invalid")
	request.BrowserContext = f.browser(pre.CSRFToken)
	for _, username := range []p.Username{"administrator", "unknown", "profile_service", "profile_disabled"} {
		if username == "profile_service" || username == "profile_disabled" {
			kind, status, email := "person", "disabled", "disabled@example.test"
			if username == "profile_service" {
				kind, status, email = "service", "active", ""
			}
			_, err = f.pool.Exec(ctx, `INSERT INTO users(username,display_name,email,kind,status,domain_id,uid_number,home_directory)
			 VALUES($1,'Ineligible',$2,$3,$4,CASE WHEN $3='service' THEN '00000000-0000-7000-8000-000000000000'::uuid ELSE NULL END,
			 CASE WHEN $3='service' THEN 30002 ELSE 30003 END,'/nonexistent')`, string(username), email, kind, status)
			if err != nil {
				t.Fatal(err)
			}
		}
		request.Username = username
		_, err = f.service.LoginLDAP(ctx, pre.Token, request)
		code(t, err, "authentication_failed")
	}
	request.Username = "profile_person"
	if _, err = f.service.LoginLDAP(ctx, pre.Token, request); err != nil {
		t.Fatal(err)
	}
	_, err = f.service.LoginLDAP(ctx, pre.Token, request)
	code(t, err, "authentication_required")
}

func TestLoginRejectsAuthorityChangedWhileVerifying(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	f := accountSetup(t, verifyFunc(func(ctx context.Context, username, password string) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	// A separate management connection changes lifecycle while the bounded
	// directory bind is in progress. Issuance must reject its old snapshot.
	management, err := pgx.Connect(context.Background(), f.pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close(context.Background())
	pre := f.preauth(t)
	result := make(chan error, 1)
	go func() {
		_, err := f.service.LoginLDAP(context.Background(), pre.Token, p.LDAPSignIn{Username: "profile_person", Password: "correct", BrowserContext: f.browser(pre.CSRFToken)})
		result <- err
	}()
	<-entered
	if _, err = management.Exec(context.Background(), `UPDATE users SET status='disabled' WHERE id=$1`, f.userID); err != nil {
		t.Fatal(err)
	}
	close(release)
	code(t, <-result, "authentication_failed")
}

func TestConcurrentOwnProfileSavesAndDurableAdmission(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	account, err := f.service.OwnAccount(ctx, credential.Token)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, name := range []string{"First", "Second"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			_, err := f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: name, ExpectedRevision: account.Profile.Revision, BrowserContext: f.browser(credential.CSRFToken)})
			results <- err
		}(name)
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else {
			code(t, err, "state_changed")
			conflict++
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("concurrent revisions both committed")
	}
	ip := p.ClientIP("192.0.2.1")
	for i := 0; i < 30; i++ {
		if _, err = f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &ip}); err != nil {
			t.Fatal(err)
		}
	}
	restarted, err := New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = restarted.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &ip})
	code(t, err, "rate_limited")
	if _, err = restarted.OwnAccount(ctx, credential.Token); err != nil {
		t.Fatal("same-configuration restart invalidated session")
	}
}

func TestOwnProfileAuditFailureRollsBack(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	f.service.recorder = &change.CaptureRecorder{Err: errors.New("audit unavailable")}
	_, err := f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: "Never committed", ExpectedRevision: 1, BrowserContext: f.browser(credential.CSRFToken)})
	code(t, err, "temporarily_unavailable")
	account, err := f.service.OwnAccount(ctx, credential.Token)
	if err != nil || account.Profile.DisplayName != "Profile person" || account.Profile.Revision != 1 {
		t.Fatal("audit failure committed profile")
	}
}

func TestDisableRevokesSessionsBeforeReenable(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	pre := f.preauth(t)
	if err := Disable(ctx, f.pool, change.PostgresRecorder{}); err != nil {
		t.Fatal(err)
	}
	reenabled, err := New(ctx, f.pool, f.config, f.service.verifier, change.PostgresRecorder{})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []p.Secret{credential.Token, pre.Token} {
		_, err = reenabled.Context(ctx, token, []p.Family{p.AccountFamily, p.PreauthenticationFamily})
		code(t, err, "authentication_required")
	}
	f.service = reenabled
	f.login(t)
}

func TestProfileRechecksLifecycleAfterWaitingForUserLock(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	management, err := pgx.Connect(ctx, f.pool.Config().ConnConfig.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close(ctx)
	tx, err := management.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, f.userID); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: "Too late", ExpectedRevision: 1, BrowserContext: f.browser(credential.CSRFToken)})
		result <- err
	}()
	// Wait for the account command's database lock, rather than relying on a
	// sleep to assume which mutation won the race.
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for {
		var waiting bool
		if err = tx.QueryRow(wait, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='grant-account' AND wait_event_type='Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-wait.Done():
			t.Fatal("profile did not reach user lock")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1`, f.userID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	code(t, <-result, "authentication_required")
	var name string
	if err = f.pool.QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, f.userID).Scan(&name); err != nil || name != "Profile person" {
		t.Fatal("stale session saved after disable")
	}
}

// Review finding S1: public failures must never lock a name out of the
// private management sign-in, which reads the unprefixed identifier.
func TestPortalLockoutIsSeparateFromManagement(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	ip := p.ClientIP("203.0.113.7")
	for _, name := range []string{"administrator", "profile_person"} {
		for i := 0; i < 6; i++ {
			pre := f.preauth(t)
			browser := f.browser(pre.CSRFToken)
			browser.ClientIP = &ip
			_, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: p.Username(name), Password: "wrong", BrowserContext: browser})
			want := "authentication_failed"
			if i > lockFreeFailures {
				want = "temporarily_locked"
			}
			code(t, err, want)
		}
		var management, portal int
		if err := f.pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM login_throttles WHERE identifier_hash=sha256(convert_to($1,'UTF8'))),
			(SELECT count(*) FROM login_throttles WHERE identifier_hash=sha256(convert_to('portal:'||$1,'UTF8')) AND locked_until>clock_timestamp())`, name).Scan(&management, &portal); err != nil {
			t.Fatal(err)
		}
		if management != 0 || portal != 1 {
			t.Fatalf("%s: management lockout rows=%d, portal locked rows=%d", name, management, portal)
		}
	}
}

// Review finding S2: one address over its own limit must not consume the
// shared budget that every other address depends on. Nor can several
// addresses together lock out the rest: every address keeps a reserved share
// of attempts that the global budget never refuses.
func TestOneClientCannotExhaustGlobalBudget(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	globalAttempts := func(purpose string) int {
		t.Helper()
		var attempts int
		if err := f.pool.QueryRow(ctx, `SELECT COALESCE(sum(attempts),0) FROM account_admission_buckets WHERE scope=$1`, purpose+"_global").Scan(&attempts); err != nil {
			t.Fatal(err)
		}
		return attempts
	}
	attacker := p.ClientIP("203.0.113.9")
	for i := 0; i < 400; i++ {
		_, _ = f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &attacker})
	}
	_, err := f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &attacker})
	code(t, err, "rate_limited")
	// Of its 30 admitted attempts, 10 were reserved; none of the refused
	// ones reached the global budget.
	if used := globalAttempts("preauth"); used != 20 {
		t.Fatal("one address used", used, "of the global budget")
	}
	victim := p.ClientIP("198.51.100.20")
	if _, err = f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &victim}); err != nil {
		t.Fatal("another address was refused:", err)
	}
	// Addresses within one IPv6 /64 share a budget.
	for i := 0; i < 30; i++ {
		v6 := p.ClientIP(fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if _, err = f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &v6}); err != nil {
			t.Fatal(err)
		}
	}
	other := p.ClientIP("2001:db8:1:2::ffff")
	_, err = f.service.CreatePreauthentication(ctx, p.PreauthRequest{Origin: f.config.Origin, ClientIP: &other})
	code(t, err, "rate_limited")

	for _, tc := range []struct {
		purpose                 string
		global, perIP, reserved int
	}{{"preauth", 300, 30, 10}, {"login", 100, 20, 5}, {"fresh", 100, 20, 5}, {"oidc", 100, 20, 5}} {
		address := func(n int) *p.ClientIP {
			ip := p.ClientIP(fmt.Sprintf("192.0.2.%d", n))
			return &ip
		}
		// Other addresses use up the global budget. Each has its reserved
		// attempts admitted first; only the rest count against it.
		busy := 0
		for used := globalAttempts(tc.purpose); used < tc.global; {
			busy++
			for i := 0; i < tc.perIP && used < tc.global; i++ {
				if err = f.service.admit(ctx, tc.purpose, address(busy)); err != nil {
					t.Fatal(tc.purpose, "refused within every limit:", err)
				}
				if i >= tc.reserved {
					used++
				}
			}
		}
		if used := globalAttempts(tc.purpose); used != tc.global {
			t.Fatal(tc.purpose, "global budget counted", used)
		}
		// An address nobody has seen still gets its reserved attempts. The
		// global budget stops its next one, well within its own limit.
		for i := 0; i < tc.reserved; i++ {
			if err = f.service.admit(ctx, tc.purpose, address(200)); err != nil {
				t.Fatal(tc.purpose, "refused a reserved attempt:", err)
			}
		}
		code(t, f.service.admit(ctx, tc.purpose, address(200)), "rate_limited")
	}
}

// Review finding S7: failed sign-ins leave an audit trail with the attempted
// name's digest and the client address.
func TestFailedSignInIsAudited(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	ip := p.ClientIP("203.0.113.44")
	pre := f.preauth(t)
	browser := f.browser(pre.CSRFToken)
	browser.ClientIP = &ip
	_, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "profile_person", Password: "wrong", BrowserContext: browser})
	code(t, err, "authentication_failed")
	var address, step string
	var hashed bool
	if err = f.pool.QueryRow(ctx, `SELECT payload->>'client_ip',payload->>'step',payload->>'identifier_hash'=encode(sha256(convert_to('portal:profile_person','UTF8')),'hex')
		FROM audit_events WHERE event_type='account_login.failed'`).Scan(&address, &step, &hashed); err != nil || address != string(ip) || step != "sign_in" || !hashed {
		t.Fatal("failed sign-in not attributable", address, step, hashed, err)
	}
}
