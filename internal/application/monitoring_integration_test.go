package application_test

import (
	"context"
	"math"
	"testing"
)

// grant_ldap_sync_duration_seconds is how long the last finished run took;
// before any run there is nothing to report.
func TestMonitoringReportsTheLastSyncRunsDuration(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `INSERT INTO ldap_reconciler_state(singleton) VALUES(true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	before, err := f.app.Monitoring(ctx)
	if err != nil || before.SyncLastDuration != nil {
		t.Fatalf("before any run: %v, %v", before.SyncLastDuration, err)
	}
	if _, err := f.pool.Exec(ctx, `WITH run AS (INSERT INTO ldap_reconciliation_runs(trigger,status,started_at,finished_at)
		VALUES('periodic','succeeded',now()-interval '12.5 seconds',now()) RETURNING id)
		UPDATE ldap_reconciler_state SET status='succeeded',last_run_id=(SELECT id FROM run),last_success_at=now() WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	after, err := f.app.Monitoring(ctx)
	if err != nil || after.SyncLastDuration == nil || math.Abs(*after.SyncLastDuration-12.5) > 0.01 {
		t.Fatalf("after a 12.5 s run: %v, %v", after.SyncLastDuration, err)
	}
}
