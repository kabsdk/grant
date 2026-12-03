package postgres

import (
	"context"
	"crypto/rand"
	"fmt"
	"io/fs"
	neturl "net/url"
	"strings"
	"sync"
	"testing"

	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func migrationDatabase(t *testing.T) string {
	t.Helper()
	url := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(admin.Config().Database, "_test") {
		admin.Close(ctx)
		t.Fatal("migration checks require disposable test storage")
	}
	name := fmt.Sprintf("grant_migration_%x_test", randomDatabaseSuffix(t))
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		admin.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	target, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	target.Path = "/" + name
	return target.String()
}

func randomDatabaseSuffix(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSchemaCheckNeverInitializesOrUpgrades(t *testing.T) {
	url := migrationDatabase(t)
	ctx := context.Background()
	if err := CheckSchema(ctx, url); err == nil || !strings.Contains(err.Error(), "grant serve") {
		t.Fatalf("uninitialized schema: %v", err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("read-only check initialized the database: %t %v", exists, err)
	}
	config, _ := pgx.ParseConfig(url)
	db := stdlib.OpenDB(*config)
	defer db.Close()
	sources, _ := fs.Sub(migrations, "migrations")
	provider, err := goose.NewProvider(goose.DialectPostgres, db, sources)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 26); err != nil {
		t.Fatal(err)
	}
	if err := CheckSchema(ctx, url); err == nil {
		t.Fatal("outdated schema accepted")
	}
	var version int64
	if err := conn.QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version`).Scan(&version); err != nil || version != 26 {
		t.Fatalf("schema check performed an upgrade: %d %v", version, err)
	}
	if err := Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	if err := CheckSchema(ctx, url); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO goose_db_version(version_id,is_applied) VALUES(99999,true)`); err != nil {
		t.Fatal(err)
	}
	if err := CheckSchema(ctx, url); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("newer schema accepted: %v", err)
	}
	if err := Migrate(ctx, url); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("migration ran on a newer schema: %v", err)
	}
}

func TestConcurrentMigrationsSerialize(t *testing.T) {
	url := migrationDatabase(t)
	start := make(chan struct{})
	errors := make(chan error, 3)
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errors <- Migrate(context.Background(), url)
		}()
	}
	close(start)
	wg.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckSchema(context.Background(), url); err != nil {
		t.Fatal(err)
	}
}
