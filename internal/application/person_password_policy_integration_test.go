package application_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"grant/internal/accountstate"
	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/personpassword"
)

type personPolicyProjectorFunc func(context.Context, personpassword.Policy) error

func (f personPolicyProjectorFunc) ProjectPolicy(ctx context.Context, p personpassword.Policy) error {
	return f(ctx, p)
}

func TestPersonPolicyEditsProjectionFailureAndStaleObservation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	root := as(bootstrapApprover(t, f))
	p, err := f.app.PersonPasswordPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.app.SetPersonPasswordPolicy(as(f.user("rules_person")), p.Revision, 15, 0, 3, true, true); !application.IsKind(err, application.KindForbidden) {
		t.Fatal("a person who is not a root owner changed the rules")
	}
	if !p.RequireSpecial {
		t.Fatal("a special character is no longer required by default")
	}
	changed, err := f.app.SetPersonPasswordPolicy(root, p.Revision, 16, 3600, 4, true, false)
	if err != nil || changed.Revision != p.Revision+1 || changed.ProjectionStatus != "pending" || changed.MinimumLength != 16 || changed.RequireSpecial {
		t.Fatal("policy edit retained projection trust", changed, err)
	}
	if same, err := f.app.SetPersonPasswordPolicy(root, changed.Revision, 16, 3600, 4, true, false); err != nil || same.Revision != changed.Revision {
		t.Fatal("saving unchanged rules made a new revision", same, err)
	}
	if _, err = f.app.SetPersonPasswordPolicy(root, p.Revision, 15, 0, 3, true, true); !application.IsKind(err, application.KindPrecondition) {
		t.Fatal("stale edit accepted")
	}
	for _, values := range [][3]int{{0, 0, 3}, {15, 2, 3}, {15, 0, 25}} {
		if _, err = f.app.SetPersonPasswordPolicy(root, changed.Revision, values[0], values[1], values[2], true, true); !application.IsKind(err, application.KindValidation) {
			t.Fatal("invalid policy accepted")
		}
	}
	uid := f.user("policy_person")
	if err = f.app.ReconcilePersonPasswordPolicy(ctx, personPolicyProjectorFunc(func(ctx context.Context, got personpassword.Policy) error {
		if got.Revision != changed.Revision || got.HistoryCount != 4 || got.MaximumAgeSeconds != 3600 {
			t.Fatal("wrong desired policy")
		}
		blocked, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		lease, err := accountstate.AcquirePassword(blocked, f.pool, uid)
		if err == nil {
			lease.Close()
			t.Fatal("projection did not exclude writer")
		}
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	p, err = f.app.PersonPasswordPolicy(ctx)
	if err != nil || !p.Ready() {
		t.Fatal("projection not recorded")
	}
	rejected := errors.New("fixture policy failure")
	if err = f.app.ReconcilePersonPasswordPolicy(ctx, personPolicyProjectorFunc(func(context.Context, personpassword.Policy) error { return rejected })); !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	p, err = f.app.PersonPasswordPolicy(ctx)
	if err != nil || p.ProjectionStatus != "failed" || p.Ready() {
		t.Fatal("failed projection still permits writes")
	}
	// A noncooperating writer is fenced by revision even without the shared lock.
	err = f.app.ReconcilePersonPasswordPolicy(ctx, personPolicyProjectorFunc(func(context.Context, personpassword.Policy) error {
		_, err := f.pool.Exec(ctx, `UPDATE person_password_policy SET minimum_length=17`)
		return err
	}))
	if !application.IsKind(err, application.KindConflict) {
		t.Fatalf("stale projection accepted: %v", err)
	}
	p, err = f.app.PersonPasswordPolicy(ctx)
	if err != nil || p.ProjectionStatus != "pending" {
		t.Fatal("new revision acknowledged by old observation")
	}
}

func TestMinuteReaperFinishesCrashedPasswordWrites(t *testing.T) {
	f := setup(t)
	f.app = application.NewWithPool(f.pool, change.PostgresRecorder{})
	ctx := context.Background()
	uid := f.user("stale_password_person")
	_, err := f.pool.Exec(ctx, `INSERT INTO person_password_operations(user_id,source,policy_revision,credential_version,recovery_version,created_at,deadline_at)
	 VALUES($1,'change',1,1,1,clock_timestamp()-interval '1 minute',clock_timestamp()-interval '30 seconds')`, uid)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.app.FinishStalePersonPasswords(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	err = f.pool.QueryRow(ctx, `SELECT state FROM person_password_operations WHERE user_id=$1`, uid).Scan(&state)
	if err != nil || state != "uncertain" {
		t.Fatal("reaper left the stale write running")
	}
	if err = f.app.FinishStalePersonPasswords(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	err = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='person_password.unconfirmed'`).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("history count=%d error=%v", count, err)
	}
}

// The rules are applied again and again; history keeps only a new outcome.
func TestPersonPolicyHistoryKeepsOnlyNewOutcomes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	ok := personPolicyProjectorFunc(func(context.Context, personpassword.Policy) error { return nil })
	refused := errors.New("fixture policy failure")
	failing := personPolicyProjectorFunc(func(context.Context, personpassword.Policy) error { return refused })
	if _, err := f.pool.Exec(ctx, `UPDATE person_password_policy SET projection_status='pending'`); err != nil {
		t.Fatal(err)
	}
	before := len(f.recorder.Snapshot())
	for _, step := range []struct {
		projector personPolicyProjectorFunc
		want      error
	}{{ok, nil}, {ok, nil}, {failing, refused}, {failing, refused}, {ok, nil}, {ok, nil}} {
		if err := f.app.ReconcilePersonPasswordPolicy(ctx, step.projector); !errors.Is(err, step.want) {
			t.Fatalf("reconcile: %v", err)
		}
	}
	var events []string
	for _, event := range f.recorder.Snapshot()[before:] {
		events = append(events, event.Kind())
	}
	want := []string{"person_password_policy.applied", "person_password_policy.failed", "person_password_policy.applied"}
	if !slices.Equal(events, want) {
		t.Fatalf("history: %v, want %v", events, want)
	}
}
