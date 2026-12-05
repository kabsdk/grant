package accounts

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/personpassword"
)

type passwordWriterFixture struct {
	verify func(context.Context, string, string, personpassword.Policy) error
	write  func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error)
}

func (w passwordWriterFixture) ObservePolicy(context.Context, personpassword.Policy) error {
	return nil
}
func (w passwordWriterFixture) VerifyCurrent(ctx context.Context, u, p string, policy personpassword.Policy) error {
	if w.verify != nil {
		return w.verify(ctx, u, p, policy)
	}
	if p != "  é 🔑 � correct  " {
		return personpassword.ErrCurrent
	}
	return nil
}
func (w passwordWriterFixture) WritePassword(ctx context.Context, u, old, next string, p personpassword.Policy) (accountstate.WriteOutcome, error) {
	return w.write(ctx, u, old, next, p)
}
func passwordSetup(t *testing.T, w passwordWriterFixture) (accountFixture, *p.AccountCredential) {
	t.Helper()
	f := accountSetup(t, nil)
	c := f.login(t)
	if err := f.service.ConfigurePassword(w); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(context.Background(), `UPDATE person_password_policy SET projection_status='applied',applied_revision=revision`); err != nil {
		t.Fatal(err)
	}
	return f, c
}
func (f accountFixture) passwordRequest(t *testing.T, c *p.AccountCredential) p.PasswordChange {
	t.Helper()
	policy, err := personpassword.Read(context.Background(), f.pool)
	if err != nil {
		t.Fatal(err)
	}
	return p.PasswordChange{CurrentPassword: "  é 🔑 � correct  ", NewPassword: "  Ç 🔐 Newly chosen password 7!  ", Confirmation: "  Ç 🔐 Newly chosen password 7!  ", ExpectedPolicyRevision: p.Revision(policy.Revision), BrowserContext: f.browser(c.CSRFToken)}
}

func TestPasswordChangeValidatesBeforeClaim(t *testing.T) {
	{
		for _, kind := range []string{"missing_current", "wrong_current", "confirmation", "common", "short", "too_long", "missing_category", "revision", "drift", "unconfigured", "csrf", "origin", "reset_family", "enrollment_family", "in_progress"} {
			t.Run(kind, func(t *testing.T) {
				var calls atomic.Int32
				w := passwordWriterFixture{write: func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error) {
					calls.Add(1)
					return accountstate.Succeeded, nil
				}}
				f, c := passwordSetup(t, w)
				ctx := context.Background()
				req := f.passwordRequest(t, c)
				before, err := accountstate.Read(ctx, f.pool, f.userID, false)
				if err != nil {
					t.Fatal(err)
				}
				want := "password_policy_rejected"
				token := c.Token
				switch kind {
				case "missing_current":
					req.CurrentPassword = ""
					want = "invalid_request"
				case "wrong_current":
					req.CurrentPassword = "wrong"
					want = "authentication_failed"
				case "confirmation":
					req.Confirmation += " "
				case "common":
					req.NewPassword = "passwordpassword"
					req.Confirmation = req.NewPassword
				case "short":
					req.NewPassword = "short"
					req.Confirmation = req.NewPassword
				case "too_long":
					req.NewPassword = p.Password("Aa7!" + strings.Repeat("a", 61))
					req.Confirmation = req.NewPassword
					want = "password_too_long"
				case "missing_category":
					// The character-mix rule is off unless the administrator turns it on.
					if _, err = f.pool.Exec(ctx, `UPDATE person_password_policy SET require_mix=true`); err != nil {
						t.Fatal(err)
					}
					req.ExpectedPolicyRevision++ // the form shows the rules as they are now
					req.NewPassword, req.Confirmation = "lowercase7!", "lowercase7!"
				case "revision":
					req.ExpectedPolicyRevision++
					want = "state_changed"
				case "drift":
					w.verify = func(context.Context, string, string, personpassword.Policy) error { return personpassword.ErrDrift }
					f.service.password = w
					want = "temporarily_unavailable"
				case "unconfigured":
					f.service.password = nil
					want = "mode_disabled"
				case "csrf":
					req.BrowserContext.CSRFToken = p.Secret(strings.Repeat("A", 43))
					want = "csrf_invalid"
				case "origin":
					req.BrowserContext.Origin = "https://evil.example.test"
					want = "origin_invalid"
				case "reset_family":
					token = f.preauth(t).Token
					want = "authentication_required"
				case "enrollment_family":
					token = p.Secret(strings.Repeat("B", 43))
					want = "authentication_required"
				case "in_progress":
					_, err = f.pool.Exec(ctx, `INSERT INTO person_password_operations(user_id,source,policy_revision,credential_version,recovery_version,deadline_at)
				VALUES($1,'cli',1,1,1,clock_timestamp()+interval '15 seconds')`, f.userID)
					if err != nil {
						t.Fatal(err)
					}
					want = "operation_in_progress"
				}
				_, err = f.service.ChangePassword(ctx, token, req)
				code(t, err, want)
				after, err := accountstate.Read(ctx, f.pool, f.userID, false)
				if err != nil || !sameSecurity(before, after) || calls.Load() != 0 {
					t.Fatal("preclaim validation changed authority")
				}
				if _, err = f.service.Context(ctx, c.Token, []p.Family{p.AccountFamily}); err != nil {
					t.Fatal("validation revoked the browser")
				}
			})
		}
	}
}

func TestPasswordChangeClaimsOnceRevokesBrowsersAndRetainsTokens(t *testing.T) {
	{
		for _, outcome := range []accountstate.WriteOutcome{accountstate.Succeeded, accountstate.Rejected, accountstate.NotSent, accountstate.Uncertain} {
			t.Run(string(outcome), func(t *testing.T) {
				var f accountFixture
				var c *p.AccountCredential
				var calls atomic.Int32
				w := passwordWriterFixture{write: func(ctx context.Context, u, old, next string, p personpassword.Policy) (accountstate.WriteOutcome, error) {
					calls.Add(1)
					if ctx.Err() != nil || u != "profile_person" || old != "  é 🔑 � correct  " || next != "  Ç 🔐 Newly chosen password 7!  " {
						t.Fatal("password bytes changed")
					}
					db, err := pgx.Connect(context.Background(), f.pool.Config().ConnString())
					if err != nil {
						t.Fatal(err)
					}
					defer db.Close(context.Background())
					var revoked, claimed bool
					err = db.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM account_sessions WHERE user_id=$1 AND revoked_at IS NULL),
				 EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND state='claimed' AND dispatched_at IS NOT NULL)`, f.userID).Scan(&revoked, &claimed)
					if err != nil || !revoked || !claimed {
						t.Fatal("write preceded durable revocation/intent")
					}
					return outcome, nil
				}}
				f, c = passwordSetup(t, w)
				if _, err := f.pool.Exec(context.Background(), `INSERT INTO api_tokens(user_id,name,token_hash,token_hint,expires_at) VALUES($1,'retained',$2,'fixture',clock_timestamp()+interval '1 hour')`, f.userID, digest("retained")); err != nil {
					t.Fatal(err)
				}
				out, err := f.service.ChangePassword(context.Background(), c.Token, f.passwordRequest(t, c))
				if outcome == accountstate.Rejected {
					code(t, err, "password_policy_rejected")
				} else if outcome == accountstate.NotSent {
					code(t, err, "temporarily_unavailable")
				} else if err != nil || out.State != string(outcome) {
					t.Fatalf("unexpected result: %+v %v", out, err)
				}
				if calls.Load() != 1 {
					t.Fatal("write retried")
				}
				_, err = f.service.Context(context.Background(), c.Token, []p.Family{p.AccountFamily})
				code(t, err, "authentication_required")
				var retained bool
				err = f.pool.QueryRow(context.Background(), `SELECT revoked_at IS NULL FROM api_tokens WHERE name='retained'`).Scan(&retained)
				if err != nil || !retained {
					t.Fatal("API token changed")
				}
			})
		}
	}
}

type passwordAuditFailure struct{ failure *atomic.Bool }

func (r passwordAuditFailure) Record(ctx context.Context, tx pgx.Tx, event change.Event) error {
	if r.failure.Load() {
		return errors.New("injected audit failure")
	}
	return (change.PostgresRecorder{}).Record(ctx, tx, event)
}

func TestClaimedPasswordDisconnectLostConnectionAndBookkeeping(t *testing.T) {
	for _, kind := range []string{"disconnect", "lost_connection", "audit_failure", "race"} {
		t.Run(kind, func(t *testing.T) {
			var f accountFixture
			var flag atomic.Bool
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			w := passwordWriterFixture{write: func(writeCtx context.Context, _, _, _ string, _ personpassword.Policy) (accountstate.WriteOutcome, error) {
				calls.Add(1)
				switch kind {
				case "disconnect":
					cancel()
					if writeCtx.Err() != nil {
						t.Fatal("browser cancellation interrupted claimed write")
					}
				case "audit_failure":
					flag.Store(true)
				case "lost_connection":
					db, err := pgx.Connect(context.Background(), f.pool.Config().ConnString())
					if err != nil {
						t.Fatal(err)
					}
					defer db.Close(context.Background())
					_, err = db.Exec(context.Background(), `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()`)
					if err != nil {
						t.Fatal(err)
					}
				case "race":
					close(entered)
					<-release
				}
				return accountstate.Succeeded, nil
			}}
			var c *p.AccountCredential
			f, c = passwordSetup(t, w)
			f.service.recorder = passwordAuditFailure{&flag}
			req := f.passwordRequest(t, c)
			var out *p.PasswordOperation
			var err error
			if kind == "race" {
				var wg sync.WaitGroup
				wg.Add(1)
				go func() { defer wg.Done(); out, err = f.service.ChangePassword(ctx, c.Token, req) }()
				<-entered
				blocked, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
				_, competing := f.service.ChangePassword(blocked, c.Token, req)
				stop()
				if competing == nil {
					t.Fatal("competing write passed")
				}
				close(release)
				wg.Wait()
			} else {
				out, err = f.service.ChangePassword(ctx, c.Token, req)
			}
			if err != nil || calls.Load() != 1 {
				t.Fatalf("operation lost: %v", err)
			}
			want := "succeeded"
			if kind == "audit_failure" || kind == "lost_connection" {
				want = "uncertain"
			}
			if out.State != want {
				t.Fatalf("got %s want %s", out.State, want)
			}
		})
	}
}

func TestLatestOwnPasswordResultAfterSignInAndAcrossPeople(t *testing.T) {
	ctx := context.Background()
	f, c := passwordSetup(t, passwordWriterFixture{write: func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error) {
		return accountstate.Succeeded, nil
	}})
	_, err := f.service.LatestOwnPasswordOperation(ctx, c.Token)
	code(t, err, "not_found")
	changed, err := f.service.ChangePassword(ctx, c.Token, f.passwordRequest(t, c))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.service.LatestOwnPasswordOperation(ctx, c.Token)
	code(t, err, "authentication_required")
	signedIn := f.login(t)
	latest, err := f.service.LatestOwnPasswordOperation(ctx, signedIn.Token)
	if err != nil || latest.OperationID != changed.OperationID || latest.State != "succeeded" {
		t.Fatalf("lost password result after sign-in: %+v %v", latest, err)
	}

	var otherID string
	if err := f.pool.QueryRow(ctx, `INSERT INTO users(username,display_name,email,uid_number,home_directory) VALUES('other_person','Other person','other@example.test',31002,'/home/other_person') RETURNING id::text`).Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	var otherOperation string
	if err := f.pool.QueryRow(ctx, `INSERT INTO person_password_operations(user_id,source,state,policy_revision,credential_version,recovery_version,created_at,deadline_at,completed_at,result_category)
        SELECT user_id,'cli','succeeded',1,credential_version,recovery_version,clock_timestamp(),clock_timestamp()+interval '1 minute',clock_timestamp(),'success'
        FROM account_security_state WHERE user_id=$1 RETURNING id::text`, otherID).Scan(&otherOperation); err != nil {
		t.Fatal(err)
	}
	pre := f.preauth(t)
	other, err := f.service.LoginLDAP(ctx, pre.Token, p.LDAPSignIn{Username: "other_person", Password: "  é 🔑 � correct  ", BrowserContext: f.browser(pre.CSRFToken)})
	if err != nil {
		t.Fatal(err)
	}
	ownLatest, err := f.service.LatestOwnPasswordOperation(ctx, signedIn.Token)
	if err != nil || ownLatest.OperationID != changed.OperationID {
		t.Fatal("newer other-person result leaked")
	}
	otherLatest, err := f.service.LatestOwnPasswordOperation(ctx, other.Token)
	if err != nil || string(otherLatest.OperationID) != otherOperation {
		t.Fatal("result was not bound to the authenticated person")
	}
	_, err = f.service.OwnPasswordOperation(ctx, other.Token, changed.OperationID)
	code(t, err, "not_found")
	_, err = f.service.LatestOwnPasswordOperation(ctx, f.preauth(t).Token)
	code(t, err, "authentication_required")

	// A newer definitive pre-send failure must replace the old success in the
	// overview, preserving its safe outcome and exposing no retry authority.
	if _, err := f.pool.Exec(ctx, `INSERT INTO person_password_operations(user_id,source,state,policy_revision,credential_version,recovery_version,deadline_at,completed_at,result_category)
        SELECT user_id,'change','not_sent',1,credential_version,recovery_version,clock_timestamp()+interval '1 minute',clock_timestamp(),'not_sent'
        FROM account_security_state WHERE user_id=$1`, f.userID); err != nil {
		t.Fatal(err)
	}
	latest, err = f.service.LatestOwnPasswordOperation(ctx, signedIn.Token)
	if err != nil || latest.OperationID == changed.OperationID || latest.State != "rejected" || latest.Failure != "directory_unavailable" {
		t.Fatal("latest safe failure not selected")
	}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
