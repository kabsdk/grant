package postgres

import (
	"context"
	"io/fs"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// The character rules become options, off where nobody relied on them: they
// stay where people chose passwords or a root owner changed the rules, and
// changing them is a new revision. Going back requires a special character
// again where nothing is required.
func TestCharacterRulesStayWhereSomeoneReliedOnThem(t *testing.T) {
	for _, c := range []struct {
		name, before string
		kept         bool
	}{
		{"fresh", ``, false},
		{"passwords chosen", `INSERT INTO person_password_operations(user_id,source,policy_revision,credential_version,recovery_version,deadline_at)
			SELECT id,'cli',1,1,1,clock_timestamp() FROM users LIMIT 1`, true},
		{"rules changed", `INSERT INTO audit_events(event_type,source,payload,occurred_at) VALUES('person_password_policy.changed','ui','{}',now())`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			url := migrationDatabase(t)
			ctx := context.Background()
			config, err := pgx.ParseConfig(url)
			if err != nil {
				t.Fatal(err)
			}
			db := stdlib.OpenDB(*config)
			defer db.Close()
			sources, _ := fs.Sub(migrations, "migrations")
			provider, err := goose.NewProvider(goose.DialectPostgres, db, sources)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := provider.UpTo(ctx, 65); err != nil {
				t.Fatal(err)
			}
			if _, err := db.ExecContext(ctx, `INSERT INTO users(username,display_name,email,uid_number,home_directory) VALUES('alice','Alice','alice@example.test',30100,'/home/alice')`); err != nil {
				t.Fatal(err)
			}
			if c.before != "" {
				if _, err := db.ExecContext(ctx, c.before); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := provider.UpTo(ctx, 66); err != nil {
				t.Fatal(err)
			}
			var mix, special bool
			var revision int64
			if err := db.QueryRowContext(ctx, `SELECT require_mix,require_special,revision FROM person_password_policy`).Scan(&mix, &special, &revision); err != nil {
				t.Fatal(err)
			}
			if mix != c.kept || special != c.kept {
				t.Fatalf("after the upgrade: mix %t, special %t, want %t", mix, special, c.kept)
			}
			var after int64
			if err := db.QueryRowContext(ctx, `UPDATE person_password_policy SET require_mix=NOT require_mix RETURNING revision`).Scan(&after); err != nil || after != revision+1 {
				t.Fatalf("a changed character rule: revision %d after %d, %v", after, revision, err)
			}
			if _, err := db.ExecContext(ctx, `UPDATE person_password_policy SET require_mix=false,require_special=false`); err != nil {
				t.Fatal(err)
			}
			if _, err := provider.DownTo(ctx, 65); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRowContext(ctx, `SELECT require_special FROM person_password_policy`).Scan(&special); err != nil || !special {
				t.Fatalf("after going back: special %t, %v", special, err)
			}
		})
	}
}
