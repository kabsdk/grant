package accounts

import (
	"context"
	"testing"
)

// Selfservice is ready only while PostgreSQL answers and has this release's
// schema, for example not while an older release is still being upgraded.
func TestReadyNeedsTheDatabaseAndThisSchema(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	if err := f.service.Ready(ctx); err != nil {
		t.Fatal("ready:", err)
	}
	if _, err := f.pool.Exec(ctx, `DELETE FROM goose_db_version WHERE version_id=(SELECT max(version_id) FROM goose_db_version)`); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Ready(ctx); err == nil {
		t.Fatal("ready with an older schema")
	}
	f.pool.Close()
	if err := f.service.Ready(ctx); err == nil {
		t.Fatal("ready without a database")
	}
}
