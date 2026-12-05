package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// Activity's email counts and its list follow one rule: everything it says
// Grant gave up on, the list can show.
func TestMailStateCountsWhatItLists(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	admin := as(bootstrapApprover(t, f))
	bob, err := app.CreateUser(admin, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"})
	mustAllow(t, "create bob", err)
	for _, m := range []struct {
		state    string
		attempts int
		age      string
	}{
		{"failed", 0, "1 hour"}, {"failed", 2, "1 hour"}, {"expired", 0, "1 hour"}, {"expired", 1, "1 hour"},
		{"retrying", 1, "1 hour"}, {"queued", 0, "1 minute"}, {"failed", 3, "8 days"},
	} {
		payload := "'{\"recipient\":\"bob@example.test\"}'::bytea"
		if m.state == "expired" {
			payload = "NULL"
		}
		if _, err := f.pool.Exec(ctx, `WITH workflow AS (INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,expires_at)
				VALUES($1,'recovery',1,1,1,1,clock_timestamp()+interval '1 day') RETURNING id)
			INSERT INTO account_mail_outbox(user_id,workflow_id,purpose,payload,state,attempts,created_at,expires_at)
			SELECT $1,workflow.id,'reset_link_notice',`+payload+`,$2,$3,clock_timestamp()-$4::interval,clock_timestamp()+interval '1 day' FROM workflow`,
			bob.ID, m.state, m.attempts, m.age); err != nil {
			t.Fatal(err)
		}
	}
	state, err := app.MailState(admin)
	mustAllow(t, "read mail state", err)
	failed := 0
	for _, p := range state.Problems {
		if p.NextAttempt == nil {
			failed++
		}
	}
	if state.Waiting != 2 || state.GaveUp != 3 || failed != state.GaveUp || len(state.Problems) != 4 {
		t.Fatalf("waiting %d, gave up %d, listed %d of them, %d problems", state.Waiting, state.GaveUp, failed, len(state.Problems))
	}
	_, err = app.MailState(as(bob.ID))
	mustForbid(t, "bob reads mail state", err)
}
