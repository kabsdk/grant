package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"grant/internal/config"
	neturl "net/url"
	"strings"
	"testing"

	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
)

func TestMaintenanceCommandsDoNotInitializeTheDatabase(t *testing.T) {
	url := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if !strings.HasSuffix(conn.Config().Database, "_test") {
		t.Fatal("CLI checks require disposable test storage")
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("grant_cli_%x_test", suffix)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)")
	target, err := neturl.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	target.Path = "/" + name
	url = target.String()
	cfg := &config.Config{DatabaseURL: url}
	checks := map[string]func() error{
		"admin":     func() error { return adminCommand(ctx, url, []string{"create-token"}) },
		"ldap plan": func() error { return ldapCommand(ctx, url, cfg, []string{"plan"}) },
		"unlink":    func() error { return unlinkOIDC(ctx, url, "alice") },
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			if err := check(); err == nil || !strings.Contains(err.Error(), "grant serve") {
				t.Fatalf("command did not stop at schema preflight: %v", err)
			}
		})
	}
	verify, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer verify.Close(ctx)
	var exists bool
	if err := verify.QueryRow(ctx, `SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("maintenance command initialized the database: %t %v", exists, err)
	}
}
