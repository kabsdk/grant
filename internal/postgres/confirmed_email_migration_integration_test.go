package postgres

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// The upgrade names the people who confirmed the same address instead of
// choosing which of them keeps it, and goes ahead once they differ.
func TestUpgradeRefusesPeopleSharingAConfirmedAddress(t *testing.T) {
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
	if _, err := provider.UpTo(ctx, 46); err != nil {
		t.Fatal(err)
	}
	for i, person := range []struct{ name, email string }{
		{"alice", "shared@example.test"}, {"bob", "Shared@Example.test"}, {"carol", "shared@example.test"},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO users(username,display_name,email,uid_number,home_directory)
			VALUES($1,$1,$2,$3,'/home/'||$1)`, person.name, person.email, 30100+i); err != nil {
			t.Fatal(err)
		}
	}
	// Carol only typed the address in.
	if _, err := db.ExecContext(ctx, `UPDATE account_security_state SET verified_email_version=email_version
		WHERE user_id IN (SELECT id FROM users WHERE username IN ('alice','bob'))`); err != nil {
		t.Fatal(err)
	}
	err = Migrate(ctx, url)
	if err == nil || !strings.Contains(err.Error(), "alice, bob") || strings.Contains(err.Error(), "carol") {
		t.Fatalf("upgrade with a shared confirmed address: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET email='bob@example.test' WHERE username='bob'`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := db.QueryRowContext(ctx, `SELECT u.username FROM account_security_state s JOIN users u ON u.id=s.user_id
		WHERE s.verified_email='shared@example.test'`).Scan(&owner); err != nil || owner != "alice" {
		t.Fatalf("confirmed owner after the upgrade: %q %v", owner, err)
	}
}
