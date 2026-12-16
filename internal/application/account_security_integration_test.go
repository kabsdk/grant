package application_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

type accountAuthority struct {
	userID, method string
	accountID      string
	proofs         map[string][]byte
	sessions       map[string][]byte
}

// There is deliberately no production issuer in phase 2. Fixtures model the
// records later issuers must create and exercise the real shared validators.
func seedAccountAuthority(t *testing.T, f *fixture, userID, method string) accountAuthority {
	t.Helper()
	ctx := context.Background()
	a := accountAuthority{userID: userID, method: method, proofs: map[string][]byte{}, sessions: map[string][]byte{}}
	if _, err := f.pool.Exec(ctx, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	a.sessions["account"] = sha256Bytes(userID + "account")
	if err := f.pool.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,authentication_method,
		credential_version,authentication_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
		SELECT $2,'account',user_id,$3,credential_version,authentication_version,lifecycle_version,
		(SELECT revision FROM account_sign_in_state),clock_timestamp()+interval '20 minutes',clock_timestamp()+interval '1 hour'
		FROM account_security_state WHERE user_id=$1 RETURNING id::text`, userID, a.sessions["account"], "ldap").Scan(&a.accountID); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ purpose, workflow, family string }{
		{"current_verification", "current_verification", ""}, {"new_mailbox", "email_change", ""},
		{"recovery", "recovery", "reset"}, {"enrollment", "enrollment", "enrollment"},
	} {
		var workflowID string
		if err := f.pool.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,
			recovery_version,lifecycle_version,proposed_email,expires_at)
			SELECT user_id,$2,email_version,credential_version,recovery_version,lifecycle_version,
			CASE WHEN $2='email_change' THEN 'new@example.test' ELSE NULL END,clock_timestamp()+interval '30 minutes'
			FROM account_security_state WHERE user_id=$1 RETURNING id::text`, userID, item.workflow).Scan(&workflowID); err != nil {
			t.Fatal(err)
		}
		a.proofs[item.purpose] = sha256Bytes(userID + item.purpose)
		if _, err := f.pool.Exec(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,
			credential_version,recovery_version,authentication_version,lifecycle_version,sign_in_revision,expires_at)
			SELECT $2,user_id,$3,$4,email_version,credential_version,recovery_version,authentication_version,lifecycle_version,
			(SELECT revision FROM account_sign_in_state),(SELECT expires_at FROM account_workflows WHERE id=$3)
			FROM account_security_state WHERE user_id=$1`, userID, a.proofs[item.purpose], workflowID, item.purpose); err != nil {
			t.Fatal(err)
		}
		if item.family != "" {
			a.sessions[item.family] = sha256Bytes(userID + item.family)
			if _, err := f.pool.Exec(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,workflow_id,email_version,
				credential_version,recovery_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
				SELECT $2,$3,user_id,$4,email_version,credential_version,recovery_version,lifecycle_version,
				(SELECT revision FROM account_sign_in_state),clock_timestamp()+interval '5 minutes',clock_timestamp()+interval '10 minutes'
				FROM account_security_state WHERE user_id=$1`, userID, a.sessions[item.family], item.family, workflowID); err != nil {
				t.Fatal(err)
			}
		}
	}
	return a
}

func (a accountAuthority) check(t *testing.T, f *fixture, validProofs, validSessions map[string]bool) {
	t.Helper()
	for purpose, digest := range a.proofs {
		id, err := accountstate.TokenUser(context.Background(), f.pool, digest, purpose)
		if validProofs[purpose] {
			if err != nil || id != a.userID {
				t.Fatalf("%s proof: id=%s err=%v", purpose, id, err)
			}
		} else if !errors.Is(err, accountstate.ErrInvalidAuthority) {
			t.Fatalf("stale %s proof: id=%s err=%v", purpose, id, err)
		}
	}
	for family, digest := range a.sessions {
		id, err := accountstate.SessionUser(context.Background(), f.pool, digest, family)
		if validSessions[family] {
			if err != nil || id != a.userID {
				t.Fatalf("%s session: id=%s err=%v", family, id, err)
			}
		} else if !errors.Is(err, accountstate.ErrInvalidAuthority) {
			t.Fatalf("stale %s session: id=%s err=%v", family, id, err)
		}
	}
}

func allProofs() map[string]bool {
	return map[string]bool{"current_verification": true, "new_mailbox": true, "recovery": true, "enrollment": true}
}
func allSessions() map[string]bool {
	return map[string]bool{"account": true, "reset": true, "enrollment": true}
}

func TestAccountSecurityInvalidationMatrix(t *testing.T) {
	for _, scenario := range []string{"profile_and_rights", "email_change_back", "disable_restore", "retire_restore", "oidc_unlink", "oidc_unlink_ldap", "sign_in_change", "sign_in_unset", "registration_change", "same_configuration", "policy_revision"} {
		t.Run(scenario, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			uid := f.user("account_person")
			method := application.SignInLDAP
			provider := &fakeOIDCIdentityProvider{}
			if scenario == "oidc_unlink" {
				method = application.SignInOIDC
			}
			verifier := fakeLDAPPasswordVerifier{"account_person": "correct password"}
			if err := f.app.ConfigureSignIn(ctx, method, verifier, provider, "registration-a"); err != nil {
				t.Fatal(err)
			}
			if scenario == "oidc_unlink" || scenario == "oidc_unlink_ldap" {
				if _, err := f.pool.Exec(ctx, `UPDATE users SET oidc_issuer='https://id.example.test',oidc_subject='subject' WHERE id=$1`, uid); err != nil {
					t.Fatal(err)
				}
			}
			a := seedAccountAuthority(t, f, uid, method)
			a.check(t, f, allProofs(), allSessions())
			before, err := accountstate.Read(ctx, f.pool, uid, false)
			if err != nil {
				t.Fatal(err)
			}
			proofs, sessions := allProofs(), allSessions()
			switch scenario {
			case "profile_and_rights":
				name := "Changed name"
				if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: uid, DisplayName: &name, ExpectedRevision: revisionOf(t, f, "users", uid)}); err != nil {
					t.Fatal(err)
				}
				group, role := f.group("g_account_rights"), f.role("r_account_rights")
				if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: uid, GroupID: group}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: uid, RoleID: role}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.app.AddDomainOwner(ctx, "", "account_person"); err != nil {
					t.Fatal(err)
				}
				// Promotion preserves links and still cannot make an account
				// credential pass the management credential parser.
				raw := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
				if _, err := f.app.AuthenticateWebSession(ctx, raw); !application.IsKind(err, application.KindUnauthorized) {
					t.Fatalf("account credential entered management: %v", err)
				}
			case "email_change_back":
				for _, email := range []string{"replacement@example.test", "account_person@example.test"} {
					if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: uid, Email: &email, ExpectedRevision: revisionOf(t, f, "users", uid)}); err != nil {
						t.Fatal(err)
					}
				}
				proofs, sessions = nil, map[string]bool{"account": true}
			case "disable_restore", "retire_restore":
				status := "disabled"
				if scenario == "retire_restore" {
					status = "retired"
				}
				for _, state := range []string{status, "active"} {
					if err := f.setStatus("user", uid, state); err != nil {
						t.Fatal(err)
					}
				}
				proofs, sessions = nil, nil
			case "oidc_unlink", "oidc_unlink_ldap":
				if err := f.app.UnlinkOIDC(change.WithSource(ctx, "cli"), "account_person"); err != nil {
					t.Fatal(err)
				}
				// Selfservice signs in with the LDAP password, so unlinking
				// a management OIDC identity leaves its authority alone.
			case "sign_in_change", "sign_in_unset", "registration_change":
				newMethod, registration := application.SignInOIDC, "registration-a"
				if scenario == "sign_in_unset" {
					newMethod = ""
				}
				if scenario == "registration_change" {
					newMethod, registration = method, "registration-b"
				}
				if err := f.app.ConfigureSignIn(ctx, newMethod, verifier, provider, registration); err != nil {
					t.Fatal(err)
				}
				delete(sessions, "account")
			case "same_configuration":
				if err := f.app.ConfigureSignIn(ctx, method, verifier, provider, "registration-a"); err != nil {
					t.Fatal(err)
				}
			case "policy_revision":
				lease, err := accountstate.AcquirePolicy(ctx, f.pool)
				if err != nil {
					t.Fatal(err)
				}
				if err := lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `UPDATE person_password_policy SET revision=revision+1,projection_status='pending'`)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			}
			a.check(t, f, proofs, sessions)
			after, err := accountstate.Read(ctx, f.pool, uid, false)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "email_change_back" && (after.EmailVersion != before.EmailVersion+2 || after.VerifiedEmailVersion != nil) {
				t.Fatalf("email versions revived: %+v", after)
			}
			if (scenario == "profile_and_rights" || scenario == "same_configuration" || scenario == "policy_revision") &&
				(after.CredentialVersion != before.CredentialVersion || after.RecoveryVersion != before.RecoveryVersion || after.EmailVersion != before.EmailVersion || after.SignInRevision != before.SignInRevision) {
				t.Fatalf("unrelated edit invalidated authority: before=%+v after=%+v", before, after)
			}
		})
	}
}

type personWriterFunc func(context.Context, string, string) (accountstate.WriteOutcome, error)

func (f personWriterFunc) WritePersonPassword(ctx context.Context, user, password string) (accountstate.WriteOutcome, error) {
	return f(ctx, user, password)
}

func TestPersonPasswordClaimInvalidatesBeforeOneWriteAndPreservesAPITokens(t *testing.T) {
	for _, outcome := range []accountstate.WriteOutcome{accountstate.Succeeded, accountstate.Rejected, accountstate.NotSent, accountstate.Uncertain} {
		for _, administrator := range []bool{false, true} {
			name := string(outcome)
			if administrator {
				name += "_administrator"
			}
			t.Run(name, func(t *testing.T) {
				f := setup(t)
				ctx := context.Background()
				uid := f.user("writer_person")
				if administrator {
					if _, err := f.app.AddDomainOwner(ctx, "", "writer_person"); err != nil {
						t.Fatal(err)
					}
				}
				lifetime := time.Hour
				token, err := f.app.CreateAPIToken(as(uid), application.CreateAPIToken{UserID: uid, Name: "retained", Lifetime: &lifetime})
				if err != nil {
					t.Fatal(err)
				}
				if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"writer_person": "old password"}, nil); err != nil {
					t.Fatal(err)
				}
				web, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "writer_person", Password: "old password"})
				if err != nil {
					t.Fatal(err)
				}
				a := seedAccountAuthority(t, f, uid, application.SignInLDAP)
				calls := 0
				password := "  é Long exact password 7!  "
				writer := personWriterFunc(func(writeCtx context.Context, user, got string) (accountstate.WriteOutcome, error) {
					calls++
					if user != "writer_person" || got != password || writeCtx.Err() != nil {
						t.Fatalf("writer input changed or cancelled")
					}
					var claimed int
					if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM person_password_operations WHERE user_id=$1 AND state='claimed' AND dispatched_at IS NOT NULL`, uid).Scan(&claimed); err != nil || claimed != 1 {
						t.Fatalf("intent was not durable before dispatch: %d %v", claimed, err)
					}
					a.check(t, f, nil, nil)
					if _, err := f.app.AuthenticateWebSession(ctx, web.Token); !application.IsKind(err, application.KindUnauthorized) {
						t.Fatalf("browser was not revoked before LDAP: %v", err)
					}
					return outcome, errors.New("sensitive directory error " + password)
				})
				// Confirmed success is the only outcome that carries no error.
				if outcome == accountstate.Succeeded {
					original := writer
					writer = personWriterFunc(func(ctx context.Context, u, p string) (accountstate.WriteOutcome, error) {
						out, _ := original(ctx, u, p)
						return out, nil
					})
				}
				op, err := f.app.SetPersonLDAPPassword(change.WithSource(ctx, "cli"), "writer_person", password, password, writer)
				if op.ID == "" || op.State != string(outcome) || calls != 1 || (err == nil) != (outcome == accountstate.Succeeded) {
					t.Fatalf("operation=%+v calls=%d err=%v", op, calls, err)
				}
				if err != nil && strings.Contains(err.Error(), password) {
					t.Fatal("directory error leaked password")
				}
				var active bool
				if err := f.pool.QueryRow(ctx, `SELECT revoked_at IS NULL FROM api_tokens WHERE id=$1`, token.ID).Scan(&active); err != nil || !active {
					t.Fatalf("API token changed: %v %v", active, err)
				}
				if outcome == accountstate.Uncertain {
					// An unconfirmed write blocks nothing: the next change goes ahead.
					if _, err := f.app.SetPersonLDAPPassword(change.WithSource(ctx, "cli"), "writer_person", password, password, writer); !errors.Is(err, application.ErrPasswordUnconfirmed) || calls != 2 {
						t.Fatalf("unconfirmed write blocked the next one: calls=%d err=%v", calls, err)
					}
				}
			})
		}
	}
}

func TestPersonPasswordExcludesMutationsAndPolicyProjection(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid := f.user("locked_person")
	writer := personWriterFunc(func(context.Context, string, string) (accountstate.WriteOutcome, error) {
		for _, mutation := range []string{"email", "lifecycle", "password", "policy"} {
			blockedCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			var err error
			switch mutation {
			case "email":
				email := "other@example.test"
				_, err = f.app.PatchUser(blockedCtx, application.UserPatch{ID: uid, Email: &email, ExpectedRevision: revisionOf(t, f, "users", uid)})
			case "lifecycle":
				status := "disabled"
				_, err = f.app.PatchUser(blockedCtx, application.UserPatch{ID: uid, Status: &status, ExpectedRevision: revisionOf(t, f, "users", uid)})
			case "password":
				_, err = f.app.SetPersonLDAPPassword(change.WithSource(blockedCtx, "cli"), "locked_person", "Second long password 7!", "Second long password 7!", personWriterFunc(func(context.Context, string, string) (accountstate.WriteOutcome, error) {
					t.Fatal("competing writer ran")
					return accountstate.Uncertain, nil
				}))
			case "policy":
				_, err = accountstate.AcquirePolicy(blockedCtx, f.pool)
			}
			cancel()
			if err == nil {
				t.Fatalf("%s crossed password exclusion", mutation)
			}
		}
		return accountstate.Succeeded, nil
	})
	if _, err := f.app.SetPersonLDAPPassword(change.WithSource(ctx, "cli"), "locked_person", "First long password 7!", "First long password 7!", writer); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("user", uid, "disabled"); err != nil {
		t.Fatalf("released lock blocked lifecycle: %v", err)
	}
}

func TestPersonPasswordBookkeepingFailureIsFinishedAutomatically(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	cli := change.WithSource(ctx, "cli")
	uid := f.user("unconfirmed_person")
	calls := 0
	writer := personWriterFunc(func(context.Context, string, string) (accountstate.WriteOutcome, error) {
		calls++
		f.recorder.Err = errors.New("injected bookkeeping failure")
		return accountstate.Succeeded, nil
	})
	op, err := f.app.SetPersonLDAPPassword(cli, "unconfirmed_person", "Long password value 7!", "Long password value 7!", writer)
	if !errors.Is(err, application.ErrPasswordUnconfirmed) || op.State != "uncertain" || calls != 1 {
		t.Fatalf("lost bookkeeping: %+v calls=%d err=%v", op, calls, err)
	}
	f.recorder.Err = nil
	var state string
	if err := f.pool.QueryRow(ctx, `SELECT state FROM person_password_operations WHERE id=$1`, op.ID).Scan(&state); err != nil || state != "claimed" {
		t.Fatalf("failed result transaction committed: state=%s err=%v", state, err)
	}
	// Until its deadline, the write counts as running and the next one waits.
	if _, err := f.app.SetPersonLDAPPassword(cli, "unconfirmed_person", "Long password value 7!", "Long password value 7!", writer); !errors.Is(err, accountstate.ErrOperationInProgress) || calls != 1 {
		t.Fatalf("second write ran alongside the first: calls=%d err=%v", calls, err)
	}
	// After it, Grant records it as unconfirmed by itself.
	if _, err := f.pool.Exec(ctx, `UPDATE person_password_operations SET deadline_at=created_at+interval '1 microsecond' WHERE id=$1`, op.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.app.FinishStalePersonPasswords(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT state FROM person_password_operations WHERE id=$1`, op.ID).Scan(&state); err != nil || state != "uncertain" {
		t.Fatalf("stale write not finished: state=%s err=%v", state, err)
	}
	// A late result can't change it.
	lease, err := accountstate.AcquirePassword(ctx, f.pool, uid)
	if err != nil {
		t.Fatal(err)
	}
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return accountstate.Finish(ctx, tx, op.ID, accountstate.Succeeded)
	})
	if err == nil {
		t.Fatal("late result overwrote the finished write")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	// And the next change goes ahead.
	writer = personWriterFunc(func(context.Context, string, string) (accountstate.WriteOutcome, error) {
		calls++
		return accountstate.Succeeded, nil
	})
	if next, err := f.app.SetPersonLDAPPassword(cli, "unconfirmed_person", "Known new password value 7!", "Known new password value 7!", writer); err != nil || next.ID == op.ID || calls != 2 {
		t.Fatalf("fresh write: %+v calls=%d err=%v", next, calls, err)
	}
}

func TestClaimedPasswordSurvivesCallerCancellationAndLostLockIsUnconfirmed(t *testing.T) {
	for _, loseLock := range []bool{false, true} {
		name := "caller_cancelled"
		if loseLock {
			name = "database_session_lost"
		}
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			uid := f.user("disconnect_person")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			writer := personWriterFunc(func(writeCtx context.Context, _, _ string) (accountstate.WriteOutcome, error) {
				cancel()
				if writeCtx.Err() != nil {
					t.Fatal("caller cancellation cancelled claimed write")
				}
				if loseLock {
					var stopped bool
					if err := f.pool.QueryRow(context.Background(), `SELECT pg_terminate_backend(pid) FROM pg_locks
						WHERE locktype='advisory' AND granted AND objsubid=1
						AND classid=((hashtextextended($1,0) >> 32) & 4294967295)::oid
						AND objid=(hashtextextended($1,0) & 4294967295)::oid`, accountstate.UserLockPrefix+uid).Scan(&stopped); err != nil || !stopped {
						t.Fatalf("terminate owned test lock session: %v %v", stopped, err)
					}
				}
				return accountstate.Succeeded, nil
			})
			op, err := f.app.SetPersonLDAPPassword(change.WithSource(ctx, "cli"), "disconnect_person", "Long password value 7!", "Long password value 7!", writer)
			if loseLock {
				if !errors.Is(err, application.ErrPasswordUnconfirmed) || op.State != "uncertain" {
					t.Fatalf("lost lock reported success: %+v %v", op, err)
				}
			} else if err != nil || op.State != "succeeded" {
				t.Fatalf("cancelled caller lost result: %+v %v", op, err)
			}
		})
	}
}

func TestAccountStateBackstopsLegacyManagementWrites(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "imported_person", DisplayName: "Imported",
		Email: "imported@example.test", UIDNumber: 30101}); err != nil {
		t.Fatal(err)
	}
	uid := userID(t, f, "imported_person")
	state, err := accountstate.Read(ctx, f.pool, uid, false)
	if err != nil || state.VerifiedEmailVersion != nil {
		t.Fatalf("a new person's address was trusted: %+v %v", state, err)
	}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{}, nil); err != nil {
		t.Fatal(err)
	}
	a := seedAccountAuthority(t, f, uid, application.SignInLDAP)
	// Older binaries and direct SQL still run these same additive triggers.
	for _, email := range []string{"other@example.test", "imported@example.test"} {
		if _, err := f.pool.Exec(ctx, `UPDATE users SET email=$2 WHERE id=$1`, uid, email); err != nil {
			t.Fatal(err)
		}
	}
	a.check(t, f, nil, map[string]bool{"account": true})
	for _, status := range []string{"disabled", "active"} {
		if _, err := f.pool.Exec(ctx, `UPDATE users SET status=$2 WHERE id=$1`, uid, status); err != nil {
			t.Fatal(err)
		}
	}
	a.check(t, f, nil, nil)
}

func TestLDAPSignInWaitsForAPasswordWriteInFlight(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.user("signin_person")
	verifier := &recordingLDAPPasswordVerifier{passwords: map[string]string{"signin_person": "old password"}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, verifier, nil); err != nil {
		t.Fatal(err)
	}
	writer := personWriterFunc(func(context.Context, string, string) (accountstate.WriteOutcome, error) {
		loginCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if _, err := f.app.SignIn(loginCtx, application.PasswordAttempt{Username: "signin_person", Password: "old password"}); err == nil {
			t.Fatal("login created authority during write")
		}
		if len(verifier.calls) != 0 {
			t.Fatal("LDAP login verified password across write exclusion")
		}
		return accountstate.Uncertain, errors.New("connection lost after dispatch")
	})
	if _, err := f.app.SetPersonLDAPPassword(change.WithSource(ctx, "cli"), "signin_person", "New long password 7!", "New long password 7!", writer); !errors.Is(err, application.ErrPasswordUnconfirmed) {
		t.Fatal(err)
	}
	// Once the write is over, unconfirmed or not, sign-in works again.
	if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "signin_person", Password: "old password"}); application.IsKind(err, application.KindUnauthorized) && len(verifier.calls) == 0 {
		t.Fatalf("unconfirmed write still blocks sign-in: %v", err)
	}
}

type oidcProviderFunc struct {
	exchange func() (application.OIDCIdentity, error)
	state    string
}

func TestOIDCAccountChangeOnlyFencesThatPerson(t *testing.T) {
	for _, reason := range []string{"password", "lifecycle", "oidc"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			changed := f.user("changed_person")
			other := f.user("other_person")
			provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
				"changed": {Issuer: "https://id.example.test", Subject: "changed", Username: "changed_person"},
				"other":   {Issuer: "https://id.example.test", Subject: "other", Username: "other_person"},
			}}
			if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
				t.Fatal(err)
			}
			begin := func() string {
				t.Helper()
				if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil {
					t.Fatal(err)
				}
				return provider.state
			}
			changedState, otherState := begin(), begin()
			if _, err := f.pool.Exec(ctx, `SELECT grant_invalidate_account($1,$2)`, changed, reason); err != nil {
				t.Fatal(err)
			}
			session, _, err := f.app.CompleteOIDCSignIn(ctx, otherState, "other")
			if err != nil || session.Principal.UserID != other {
				t.Fatalf("another person's change interrupted sign-in: %v", err)
			}
			if _, _, err := f.app.CompleteOIDCSignIn(ctx, changedState, "changed"); !application.IsKind(err, application.KindUnauthorized) {
				t.Fatalf("affected person's stale attempt survived: %v", err)
			}
			if _, _, err := f.app.CompleteOIDCSignIn(ctx, begin(), "changed"); err != nil {
				t.Fatalf("fresh attempt refused after account change: %v", err)
			}
		})
	}
}

func TestOIDCAccountChangeFencesCodeExchange(t *testing.T) {
	for _, reason := range []string{"password", "lifecycle", "oidc"} {
		t.Run(reason, func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			uid := f.user("exchange_person")
			provider := &oidcProviderFunc{exchange: func() (application.OIDCIdentity, error) {
				if _, err := f.pool.Exec(ctx, `SELECT grant_invalidate_account($1,$2)`, uid, reason); err != nil {
					t.Fatal(err)
				}
				return application.OIDCIdentity{Issuer: "https://id.example.test", Subject: "exchange", Username: "exchange_person"}, nil
			}}
			if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
				t.Fatal(err)
			}
			if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "code"); !application.IsKind(err, application.KindUnauthorized) {
				t.Fatalf("callback survived a security change during exchange: %v", err)
			}
		})
	}
}

func (p *oidcProviderFunc) AuthorizationURL(state, _, _ string, _ time.Duration) (string, error) {
	p.state = state
	return "https://id.example.test/authorize", nil
}
func (p *oidcProviderFunc) ExchangeAndVerify(context.Context, string, string, string, time.Time, time.Duration) (application.OIDCIdentity, error) {
	return p.exchange()
}

func TestOIDCUnlinkFencesACallbackAlreadyExchangingItsCode(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid := f.user("callback_person")
	if _, err := f.pool.Exec(ctx, `UPDATE users SET oidc_issuer='https://id.example.test',oidc_subject='subject' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	provider := &oidcProviderFunc{exchange: func() (application.OIDCIdentity, error) {
		if err := f.app.UnlinkOIDC(change.WithSource(ctx, "cli"), "callback_person"); err != nil {
			t.Fatal(err)
		}
		return application.OIDCIdentity{Issuer: "https://id.example.test", Subject: "subject", Username: "callback_person"}, nil
	}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "code"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("in-flight callback survived unlink: %v", err)
	}
	var linked bool
	if err := f.pool.QueryRow(ctx, `SELECT oidc_issuer IS NOT NULL FROM users WHERE id=$1`, uid).Scan(&linked); err != nil || linked {
		t.Fatalf("callback relinked identity: %v %v", linked, err)
	}
}

func TestAccountProofFamilyAndCrossUserConstraints(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid, other := f.user("bound_person"), f.user("other_person")
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{}, nil); err != nil {
		t.Fatal(err)
	}
	a := seedAccountAuthority(t, f, uid, application.SignInLDAP)
	if _, err := accountstate.TokenUser(ctx, f.pool, a.proofs["enrollment"], "recovery"); !errors.Is(err, accountstate.ErrInvalidAuthority) {
		t.Fatalf("proof substituted purpose: %v", err)
	}
	if _, err := accountstate.SessionUser(ctx, f.pool, a.sessions["reset"], "account"); !errors.Is(err, accountstate.ErrInvalidAuthority) {
		t.Fatalf("limited session became normal: %v", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE account_tokens SET user_id=$2 WHERE token_hash=$1`, a.proofs["recovery"], other); err == nil {
		t.Fatal("token moved to a different person")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE account_sessions SET user_id=$2 WHERE token_hash=$1`, a.sessions["reset"], other); err == nil {
		t.Fatal("limited session moved to a different person")
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO account_sessions(token_hash,family,sign_in_revision,idle_expires_at,absolute_expires_at)
		VALUES($1,'account',1,clock_timestamp()+interval '1 minute',clock_timestamp()+interval '1 minute')`, sha256Bytes("malformed")); err == nil {
		t.Fatal("normal session without identity accepted")
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO person_password_operations(user_id,source,state,policy_revision,credential_version,recovery_version,deadline_at,completed_at)
		VALUES($1,'cli','succeeded',1,1,1,clock_timestamp()+interval '15 seconds',clock_timestamp())`, uid); err == nil {
		t.Fatal("password success without explicit result category accepted")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE person_password_policy SET maximum_age_seconds=2`); err == nil {
		t.Fatal("unsupported aging policy accepted")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1`, a.proofs["recovery"]); err != nil {
		t.Fatal(err)
	}
	if _, err := accountstate.TokenUser(ctx, f.pool, a.proofs["recovery"], "recovery"); !errors.Is(err, accountstate.ErrInvalidAuthority) {
		t.Fatalf("consumed proof replayed: %v", err)
	}
}

func TestPasswordLockConnectionCleanup(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid := f.user("lease_person")
	for _, loseOwnership := range []bool{false, true} {
		lease, err := accountstate.AcquirePassword(ctx, f.pool, strings.ToUpper(uid))
		if err != nil {
			t.Fatal(err)
		}
		var pid uint32
		if err := lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				return err
			}
			if loseOwnership {
				_, err := tx.Exec(ctx, `SELECT pg_advisory_unlock_all()`)
				return err
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		err = lease.Close()
		if (err != nil) != loseOwnership {
			t.Fatalf("lock release outcome %v lost=%v", err, loseOwnership)
		}
		if loseOwnership {
			var exists bool
			if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1)`, pid).Scan(&exists); err != nil || exists {
				t.Fatalf("uncertain connection returned to pool: %v %v", exists, err)
			}
		}
	}
	conn, err := f.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, accountstate.UserLockPrefix+uid); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, `SELECT pg_advisory_unlock_all()`)
	blockedCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if lease, err := accountstate.AcquirePassword(blockedCtx, f.pool, uid); err == nil {
		lease.Close()
		t.Fatal("competing lock unexpectedly acquired")
	}
	// Use the separate, pinned session to prove the policy lock is available
	// in this database. pg_locks also includes locks from other test databases,
	// and cancellation may close the failed session asynchronously.
	checkCtx, checkCancel := context.WithTimeout(ctx, accountstate.LockBudget)
	defer checkCancel()
	if _, err := conn.Exec(checkCtx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, accountstate.PolicyLock); err != nil {
		t.Fatalf("failed acquisition did not release policy lock: %v", err)
	}
}
