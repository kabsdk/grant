package accounts

import (
	"context"
	"errors"
	"testing"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// A refusal says when to try again: when the window that refused it ends,
// or for mail, when the person's next email may go.
func TestRefusalsSayWhenToTryAgain(t *testing.T) {
	f := accountSetup(t, nil)
	near := func(what string, got time.Time, want time.Duration) {
		t.Helper()
		if d := time.Until(got); d < want-5*time.Second || d > want+time.Second {
			t.Errorf("%s: try again in %s, want %s", what, d.Round(time.Second), want)
		}
	}
	run := func(fn func(context.Context, pgx.Tx) error) {
		t.Helper()
		if err := f.service.transact(context.Background(), fn); err != nil {
			t.Fatal(err)
		}
	}
	client := func(ip string, global, perIP, reserved int) (clientVerdict, time.Time) {
		t.Helper()
		address := p.ClientIP(ip)
		var verdict clientVerdict
		var ends time.Time
		run(func(ctx context.Context, tx pgx.Tx) (err error) {
			verdict, ends, err = clientBudget(ctx, tx, "login", &address, global, perIP, reserved, 900)
			return err
		})
		return verdict, ends
	}
	client("198.51.100.5", 1000, 2, 0)
	client("198.51.100.5", 1000, 2, 0)
	if verdict, ends := client("198.51.100.5", 1000, 2, 0); verdict != clientOverOwnLimit {
		t.Errorf("a third attempt from one address: %d", verdict)
	} else {
		near("an address over its own limit", ends, 15*time.Minute)
	}
	if verdict, ends := client("198.51.100.6", 0, 10, 0); verdict != clientOverGlobalLimit {
		t.Errorf("an attempt past the global budget: %d", verdict)
	} else {
		near("past the global budget", ends, 15*time.Minute)
	}

	// The person's next email waits MailInterval after the last one.
	if _, err := f.pool.Exec(context.Background(), `WITH workflow AS (INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,expires_at)
		VALUES($1,'recovery',1,1,1,1,clock_timestamp()+interval '1 day') RETURNING id)
		INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,state,attempts,created_at,expires_at)
		SELECT $1,workflow.id,'reset_link_notice','{"recipient":"profile@example.test"}'::bytea,'queued',0,clock_timestamp(),clock_timestamp()+interval '1 day' FROM workflow`, f.userID); err != nil {
		t.Fatal(err)
	}
	var refusal *Error
	run(func(ctx context.Context, tx pgx.Tx) error {
		if err := mailBudget(ctx, tx, f.userID); !errors.As(err, &refusal) || refusal.Code != "rate_limited" {
			t.Errorf("a second email at once: %v", err)
		} else {
			near("a second email at once", refusal.RetryAt, accountstate.MailInterval)
		}
		return nil
	})
	// Past that, five an hour.
	if _, err := f.pool.Exec(context.Background(), `UPDATE account_mail_outbox SET created_at=created_at-interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	run(func(ctx context.Context, tx pgx.Tx) error {
		for i := range 6 {
			err := mailBudget(ctx, tx, f.userID)
			if i < 5 && err != nil {
				t.Errorf("email %d in the hour: %v", i+1, err)
			}
			if i == 5 {
				if !errors.As(err, &refusal) || refusal.Code != "rate_limited" {
					t.Errorf("a sixth email in the hour: %v", err)
				} else {
					near("a sixth email in the hour", refusal.RetryAt, time.Hour)
				}
			}
		}
		return nil
	})
}
