package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
)

func TestLDAPEmailSnapshotAndConditionalProjection(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	uid := f.user("projection_person")
	if _, err := f.pool.Exec(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,proposed_email,previous_email,expires_at)
 SELECT user_id,'email_change',email_version,credential_version,recovery_version,lifecycle_version,'pending@example.test','projection_person@example.test',clock_timestamp()+interval '1 hour'
 FROM account_security_state WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	snapshot, err := f.app.LDAPDesiredState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Users) != 1 || snapshot.Users[0].ID != uid || snapshot.Users[0].EmailVersion != 1 || snapshot.Users[0].Email != "projection_person@example.test" {
		t.Fatal("snapshot projected pending address or omitted immutable versions")
	}
	record := func(version int64, state, category string) {
		t.Helper()
		if err := f.app.RecordLDAPEmailProjection(ctx, uid, version, state, category); err != nil {
			t.Fatal(err)
		}
	}
	read := func(wantVersion int64, wantState string, wantApplied *int64) {
		t.Helper()
		var version int64
		var state string
		var applied *int64
		if err := f.pool.QueryRow(ctx, `SELECT observed_email_version,state,applied_email_version FROM account_directory_projection WHERE user_id=$1`, uid).Scan(&version, &state, &applied); err != nil {
			t.Fatal(err)
		}
		if version != wantVersion || state != wantState || (applied == nil) != (wantApplied == nil) || applied != nil && *applied != *wantApplied {
			t.Fatalf("wrong projection: %d %s %v", version, state, applied)
		}
	}
	one, two := int64(1), int64(2)
	record(1, "applied", "none")
	read(1, "applied", &one)
	if _, err := f.pool.Exec(ctx, `UPDATE users SET email='accepted@example.test' WHERE id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	// Both late success and failure from the old immutable snapshot are ignored.
	record(1, "failed", "directory_rejected")
	read(1, "applied", &one)
	record(1, "applied", "none")
	read(1, "applied", &one)
	record(2, "failed", "directory_unavailable")
	read(2, "failed", &one)
	record(1, "applied", "none")
	read(2, "failed", &one)
	record(2, "applied", "none")
	read(2, "applied", &two)
	snapshot, err = f.app.LDAPDesiredState(ctx)
	if err != nil || snapshot.Users[0].Email != "accepted@example.test" || snapshot.Users[0].EmailVersion != 2 {
		t.Fatal("accepted snapshot lost on projection failure", err)
	}
	if err = f.app.RecordLDAPEmailProjection(ctx, uid, 2, "applied", "directory_rejected"); err == nil {
		t.Fatal("unsafe projection status accepted")
	}
}

func TestLDAPEmailProjectionBatchIgnoresStaleSnapshots(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	first, second := f.user("batch_first"), f.user("batch_second")
	if _, err := f.pool.Exec(ctx, `UPDATE users SET email='new@example.test' WHERE id=$1`, second); err != nil {
		t.Fatal(err)
	}
	if err := f.app.RecordLDAPEmailProjections(ctx, []application.LDAPEmailProjection{
		{UserID: first, EmailVersion: 1, State: "applied", Error: "none"},
		{UserID: second, EmailVersion: 1, State: "applied", Error: "none"},
	}); err != nil {
		t.Fatal(err)
	}
	var applied int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM account_directory_projection WHERE state='applied'`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("batch acknowledged a stale email: %d %v", applied, err)
	}
	if err := f.app.RecordLDAPEmailProjections(ctx, []application.LDAPEmailProjection{
		{UserID: first, EmailVersion: 1, State: "failed", Error: "directory_rejected"},
		{UserID: second, EmailVersion: 2, State: "applied", Error: "directory_rejected"},
	}); err == nil {
		t.Fatal("invalid batch accepted")
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM account_directory_projection WHERE state='applied'`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("invalid batch partially committed: %d %v", applied, err)
	}
}
