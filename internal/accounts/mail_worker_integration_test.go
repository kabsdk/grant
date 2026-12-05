package accounts

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"grant/internal/accountmail"
)

// queueRaw inserts n queued messages for the fixture's person in one
// workflow, with payload as their stored message.
func queueRaw(t *testing.T, f accountFixture, n int, purpose, payload string) {
	t.Helper()
	mailSQL(t, f, `WITH workflow AS (INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,expires_at)
			VALUES($1,'recovery',1,1,1,1,clock_timestamp()+interval '1 day') RETURNING id)
		INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,expires_at)
		SELECT $1,workflow.id,$2,convert_to($3,'UTF8'),clock_timestamp()+interval '1 hour' FROM workflow,generate_series(1,$4)`,
		f.userID, purpose, payload, n)
}

// Each second the worker sends until nothing is due, not one message a
// second.
func TestTheMailWorkerSendsEverythingDue(t *testing.T) {
	f, store := verificationSetup(t)
	queueRaw(t, f, 3, "reset_link_notice", `{"recipient":"not an address","token":""}`)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		store.Run(ctx, sendFunc(func(context.Context, accountmail.Message) error { return nil }))
	}()
	deadline := time.Now().Add(1900 * time.Millisecond)
	var left int
	for time.Now().Before(deadline) {
		if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_mail_outbox WHERE state='queued'`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if left != 0 {
		t.Fatalf("%d of 3 messages still queued after the first tick", left)
	}
}

// A request email a full queue can't take is logged, and the request goes on.
func TestAFullQueueLogsTheRequestEmailItDrops(t *testing.T) {
	f, _ := verificationSetup(t)
	ctx := context.Background()
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	queueRaw(t, f, accountmail.QueueLimit, "reset_link_notice", `{"recipient":"profile@example.test","token":""}`)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	workflow, err := f.service.QueueRequestNotice(ctx, tx, f.userID, "decided")
	if err != nil || workflow != "" || !strings.Contains(logged.String(), "the queue is full, so a request_decided_notice email") {
		t.Fatalf("workflow %q, %v, log: %s", workflow, err, logged.String())
	}
}
