package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func TestAccountSecurityUpgradePreservesManagementAndDistrustsExistingMail(t *testing.T) {
	databaseURL := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	var current string
	if err := admin.QueryRow(ctx, `SELECT current_database()`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(current, "_test") {
		t.Fatal("upgrade test requires a disposable database ending in _test")
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("grant_account_upgrade_%x_test", raw)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(ctx, `DROP DATABASE `+quoted+` WITH (FORCE)`); err != nil {
			t.Error(err)
		}
	}()
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	goose.SetBaseFS(migrations)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpToContext(ctx, db, "migrations", 26); err != nil {
		t.Fatal(err)
	}
	var uid string
	if err := db.QueryRowContext(ctx, `INSERT INTO users(username,display_name,email,uid_number,home_directory)
		VALUES('legacy_person','Legacy person','legacy@example.test',30101,'/home/legacy_person') RETURNING id::text`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("legacy opaque management session"))
	if _, err := db.ExecContext(ctx, `INSERT INTO web_sessions(user_id,token_hash,credential_type,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'ldap_password',clock_timestamp()+interval '20 minutes',clock_timestamp()+interval '1 hour')`, uid, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpToContext(ctx, db, "migrations", 35); err != nil {
		t.Fatal(err)
	}
	// Seed the former encrypted queue and parent-bound authority at version 35.
	// No SMTP process is started; these are synthetic database-only records.
	if _, err := db.ExecContext(ctx, `WITH w AS (
 INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,expires_at)
 VALUES($1,'current_verification',1,1,1,1,clock_timestamp()+interval '1 hour') RETURNING id,user_id,expires_at),
 tokens AS (INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,authentication_version,lifecycle_version,sign_in_revision,expires_at)
 SELECT sha256(n::text::bytea),w.user_id,w.id,'current_verification',1,1,1,1,1,1,w.expires_at FROM w CROSS JOIN generate_series(1,3) n RETURNING id,workflow_id,user_id,expires_at)
 INSERT INTO account_mail_outbox(user_id,workflow_id,token_id,purpose,key_id,payload,expires_at,state,accepted_at,error_category)
 SELECT user_id,workflow_id,id,'current_verification','0123456789abcdef',
 CASE WHEN row_number() OVER (ORDER BY id)=1 THEN decode(repeat('00',29),'hex') ELSE NULL END,expires_at,
 CASE row_number() OVER (ORDER BY id) WHEN 1 THEN 'queued' WHEN 2 THEN 'accepted' ELSE 'failed' END,
 CASE WHEN row_number() OVER (ORDER BY id)=2 THEN clock_timestamp() ELSE NULL END,
 CASE WHEN row_number() OVER (ORDER BY id)=3 THEN 'key_unavailable' ELSE 'none' END FROM tokens`, uid); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO account_sessions(user_id,parent_web_session_id,family,token_hash,authentication_method,
 credential_version,authentication_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
 SELECT user_id,id,'account',sha256('former main adapter'::bytea),'ldap',1,1,1,1,idle_expires_at,absolute_expires_at FROM web_sessions WHERE user_id=$1`, uid); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		t.Fatal(err)
	}
	var cancelled, accepted, revokedProofs, revokedBindings, retiredKeyErrors int
	if err := db.QueryRowContext(ctx, `SELECT
 (SELECT count(*) FROM account_mail_outbox WHERE state='cancelled' AND payload IS NULL),
 (SELECT count(*) FROM account_mail_outbox WHERE state='accepted' AND payload IS NULL),
 (SELECT count(*) FROM account_tokens WHERE revoked_at IS NOT NULL),
 (SELECT count(*) FROM account_sessions WHERE parent_web_session_id IS NOT NULL AND revoked_at IS NOT NULL),
 (SELECT count(*) FROM account_mail_outbox WHERE state='failed' AND payload IS NULL AND error_category='none')`).
		Scan(&cancelled, &accepted, &revokedProofs, &revokedBindings, &retiredKeyErrors); err != nil || cancelled != 1 || accepted != 1 || revokedProofs != 1 || revokedBindings != 1 || retiredKeyErrors != 1 {
		t.Fatalf("legacy mail/binding retirement: %d %d %d %d %d %v", cancelled, accepted, revokedProofs, revokedBindings, retiredKeyErrors, err)
	}
	var verified *int64
	var emailVersion int64
	if err := db.QueryRowContext(ctx, `SELECT email_version,verified_email_version FROM account_security_state WHERE user_id=$1`, uid).Scan(&emailVersion, &verified); err != nil || emailVersion != 1 || verified != nil {
		t.Fatalf("legacy address gained trust: %d %v %v", emailVersion, verified, err)
	}
	var preserved bool
	if err := db.QueryRowContext(ctx, `SELECT revoked_at IS NULL AND credential_version=1 AND lifecycle_version=1 FROM web_sessions WHERE user_id=$1`, uid).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("migration changed existing management session: %v %v", preserved, err)
	}
	// An older management writer can still insert and edit users, while the
	// retained additive schema keeps the security versions monotonic.
	if _, err := db.ExecContext(ctx, `INSERT INTO users(username,display_name,email,uid_number,home_directory)
		VALUES('old_binary_person','Old binary','old@example.test',30102,'/home/old_binary_person')`); err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"changed@example.test", "legacy@example.test"} {
		if _, err := db.ExecContext(ctx, `UPDATE users SET email=$2 WHERE id=$1`, uid, email); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT email_version FROM account_security_state WHERE user_id=$1`, uid).Scan(&emailVersion); err != nil || emailVersion != 3 {
		t.Fatalf("legacy writer bypassed invalidation: %d %v", emailVersion, err)
	}
	for _, status := range []string{"disabled", "active"} {
		if _, err := db.ExecContext(ctx, `UPDATE users SET status=$2 WHERE id=$1`, uid, status); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM web_sessions WHERE user_id=$1`, uid).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("restore revived legacy session: %v %v", preserved, err)
	}
}
