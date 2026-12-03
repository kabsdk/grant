package accounts

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/personpassword"
)

// passwordNoticeSetup is passwordSetup with account mail, whose messages the
// tests capture in memory: no SMTP connection or real recipient is involved,
// and the only address is the fixture's profile@example.test.
func passwordNoticeSetup(t *testing.T, outcome accountstate.WriteOutcome, confirmed bool) (accountFixture, *p.AccountCredential, *accountmail.Store) {
	t.Helper()
	f, c := passwordSetup(t, passwordWriterFixture{write: func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error) {
		return outcome, nil
	}})
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	if confirmed {
		mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	}
	return f, c, store
}

func (f accountFixture) passwordNotices(t *testing.T) (notices, workflows int) {
	t.Helper()
	if err := f.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM account_mail_outbox WHERE purpose='password_changed'),
	 (SELECT count(*) FROM account_workflows WHERE purpose='password_change')`).Scan(&notices, &workflows); err != nil {
		t.Fatal(err)
	}
	return notices, workflows
}

func TestPasswordChangeQueuesANoticeOnlyWhenTheChangeIsRecorded(t *testing.T) {
	for _, outcome := range []accountstate.WriteOutcome{accountstate.Succeeded, accountstate.Rejected, accountstate.NotSent, accountstate.Uncertain} {
		t.Run(string(outcome), func(t *testing.T) {
			ctx := context.Background()
			f, c, store := passwordNoticeSetup(t, outcome, true)
			request := f.passwordRequest(t, c)
			out, err := f.service.ChangePassword(ctx, c.Token, request)
			switch outcome {
			case accountstate.Rejected:
				code(t, err, "password_policy_rejected")
			case accountstate.NotSent:
				code(t, err, "temporarily_unavailable")
			default:
				if err != nil || out.State != string(outcome) {
					t.Fatalf("unexpected result: %+v %v", out, err)
				}
			}
			notices, workflows := f.passwordNotices(t)
			if want := boolInt(outcome == accountstate.Succeeded); notices != want || workflows != want {
				t.Fatalf("%d notices and %d workflows, want %d", notices, workflows, want)
			}
			if outcome != accountstate.Succeeded {
				return
			}
			var payload []byte
			var state, recipient string
			if err = f.pool.QueryRow(ctx, `SELECT m.payload,w.state,w.previous_email FROM account_mail_outbox m JOIN account_workflows w ON w.id=m.workflow_id
			 WHERE m.purpose='password_changed' AND m.user_id=$1 AND m.token_id IS NULL`, f.userID).Scan(&payload, &state, &recipient); err != nil {
				t.Fatal(err)
			}
			if state != "completed" || recipient != "profile@example.test" {
				t.Fatalf("workflow %s for %s", state, recipient)
			}
			for _, secret := range []p.Password{request.CurrentPassword, request.NewPassword} {
				if bytes.Contains(payload, []byte(secret)) {
					t.Fatal("the queued notice holds a password")
				}
			}
			var sent []accountmail.Message
			did, err := store.Step(ctx, sendFunc(func(_ context.Context, m accountmail.Message) error {
				sent = append(sent, m)
				return nil
			}))
			if err != nil || !did || len(sent) != 1 {
				t.Fatalf("dispatch: %v %v %d", did, err, len(sent))
			}
			m := sent[0]
			if m.Recipient != "profile@example.test" || m.Purpose != "password_changed" || m.Link != "" || m.Username != "profile_person" {
				t.Fatalf("wrong notice: %+v", m)
			}
			if err = f.pool.QueryRow(ctx, `SELECT state FROM account_mail_outbox WHERE purpose='password_changed' AND payload IS NULL`).Scan(&state); err != nil || state != "accepted" {
				t.Fatal("sent notice kept its payload", state, err)
			}
			if did, err = store.Step(ctx, sendFunc(func(context.Context, accountmail.Message) error {
				t.Fatal("the notice was sent twice")
				return nil
			})); err != nil || did {
				t.Fatal("unexpected mail", did, err)
			}
		})
	}
}

func TestPasswordChangeNoticeNeedsAConfirmedAddressAndARecordedChange(t *testing.T) {
	for _, kind := range []string{"unconfirmed", "wrong_current", "policy", "audit_failure", "queue_full"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			f, c, _ := passwordNoticeSetup(t, accountstate.Succeeded, kind != "unconfirmed")
			request := f.passwordRequest(t, c)
			want, state := "", "succeeded"
			switch kind {
			case "wrong_current":
				request.CurrentPassword, want = "wrong", "authentication_failed"
			case "policy":
				request.NewPassword, request.Confirmation, want = "short", "short", "password_policy_rejected"
			case "audit_failure":
				// Recording the result fails after the directory took the new
				// password, so the change isn't recorded as made.
				var failed atomic.Bool
				f.service.recorder = passwordAuditFailure{&failed}
				f.service.password = passwordWriterFixture{write: func(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error) {
					failed.Store(true)
					return accountstate.Succeeded, nil
				}}
				state = "uncertain"
			case "queue_full":
				// A notice that can't be queued undoes the record of the change
				// with it: they are one transaction.
				mailSQL(t, f, `INSERT INTO account_workflows(user_id,purpose,state,email_version,credential_version,recovery_version,lifecycle_version,previous_email,expires_at,ended_at)
				 SELECT user_id,'recovery','completed',email_version,credential_version,recovery_version,lifecycle_version,'profile@example.test',clock_timestamp()+interval '1 day',clock_timestamp()
				 FROM account_security_state WHERE user_id=$1`, f.userID)
				mailSQL(t, f, `INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,expires_at)
				 SELECT $1,(SELECT id FROM account_workflows WHERE user_id=$1 AND purpose='recovery'),'recovery_completed','{}',clock_timestamp()+interval '1 day'
				 FROM generate_series(1,$2::int)`, f.userID, accountmail.QueueLimit)
				state = "uncertain"
			}
			out, err := f.service.ChangePassword(ctx, c.Token, request)
			if want != "" {
				code(t, err, want)
			} else if err != nil || out.State != state {
				t.Fatalf("unexpected result: %+v %v", out, err)
			}
			if notices, workflows := f.passwordNotices(t); notices != 0 || workflows != 0 {
				t.Fatalf("%d notices and %d workflows for a change that wasn't recorded as made, or without a confirmed address", notices, workflows)
			}
			var recorded int
			if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='person_password.succeeded'`).Scan(&recorded); err != nil || recorded != boolInt(kind == "unconfirmed") {
				t.Fatal("recorded changes:", recorded, err)
			}
		})
	}
}
