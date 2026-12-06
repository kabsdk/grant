package application_test

import (
	"context"
	"strings"
	"testing"

	"grant/internal/application"
)

// Sign-in locks, OIDC attempts and sessions go a day after they end; a
// session something still names stays, and so does its web session.
func TestPruneExpiredDeletesWhatEndedADayAgo(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	person, err := f.app.CreateUser(ctx, application.CreateUser{Username: "pruned_person", DisplayName: "Pruned Person", Email: "pruned@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO login_throttles(identifier_hash,failed_attempts,last_failed_at,locked_until) VALUES
		 (sha256('old'),9,now()-interval '2 days',now()-interval '2 days'),
		 (sha256('recent'),9,now()-interval '1 hour',now()+interval '10 minutes'),
		 (sha256('never failed'),0,NULL,NULL)`,
		`INSERT INTO web_sessions(id,user_id,token_hash,created_at,idle_expires_at,absolute_expires_at,revoked_at) VALUES
		 ('00000000-0000-7000-8000-00000000a001',$1,sha256('w1'),now()-interval '3 days',now()-interval '3 days'+interval '30 minutes',now()-interval '3 days'+interval '8 hours',now()-interval '2 days'),
		 ('00000000-0000-7000-8000-00000000a002',$1,sha256('w2'),now()-interval '3 days',now()-interval '3 days'+interval '30 minutes',now()-interval '3 days'+interval '8 hours',NULL),
		 ('00000000-0000-7000-8000-00000000a003',$1,sha256('w3'),now()-interval '2 hours',now()+interval '30 minutes',now()+interval '6 hours',now()-interval '1 hour'),
		 ('00000000-0000-7000-8000-00000000a004',$1,sha256('w4'),now()-interval '1 minute',now()+interval '30 minutes',now()+interval '8 hours',NULL),
		 ('00000000-0000-7000-8000-00000000a005',$1,sha256('w5'),now()-interval '3 days',now()-interval '3 days'+interval '30 minutes',now()-interval '3 days'+interval '8 hours',NULL)`,
		`INSERT INTO account_sessions(id,token_hash,family,user_id,credential_version,lifecycle_version,authentication_method,authentication_version,
		 sign_in_revision,created_at,idle_expires_at,absolute_expires_at,revoked_at,parent_web_session_id) VALUES
		 ('00000000-0000-7000-8000-00000000b001',sha256('a1'),'preauthentication',NULL,NULL,NULL,NULL,NULL,1,now()-interval '3 days',now()-interval '3 days'+interval '10 minutes',now()-interval '3 days'+interval '10 minutes',NULL,NULL),
		 ('00000000-0000-7000-8000-00000000b002',sha256('a2'),'preauthentication',NULL,NULL,NULL,NULL,NULL,1,now()-interval '3 days',now()-interval '3 days'+interval '10 minutes',now()-interval '3 days'+interval '10 minutes',NULL,NULL),
		 ('00000000-0000-7000-8000-00000000b003',sha256('a3'),'account',$1,1,1,'ldap',1,1,now()-interval '2 hours',now()+interval '30 minutes',now()+interval '6 hours',now()-interval '1 hour','00000000-0000-7000-8000-00000000a005'),
		 ('00000000-0000-7000-8000-00000000b004',sha256('a4'),'preauthentication',NULL,NULL,NULL,NULL,NULL,1,now()-interval '3 days',now()-interval '3 days'+interval '10 minutes',now()-interval '3 days'+interval '10 minutes',NULL,NULL)`,
		`INSERT INTO account_oidc_attempts(state_hash,purpose,sign_in_revision,oidc_attempt_version,created_at,expires_at,correlation_hash,initiating_session_id,nonce,pkce_verifier) VALUES
		 (sha256('s1'),'sign_in',1,1,now(),now()+interval '10 minutes',sha256('c1'),'00000000-0000-7000-8000-00000000b002',repeat('n',43),repeat('p',43)),
		 (sha256('s2'),'sign_in',1,1,now()-interval '3 days',now()-interval '3 days'+interval '10 minutes',sha256('c2'),'00000000-0000-7000-8000-00000000b004',repeat('n',43),repeat('p',43))`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = append(args, person.ID)
		}
		if _, err := f.pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := f.app.PruneExpired(ctx)
	if err != nil || deleted != 7 {
		t.Fatalf("deleted %d, %v; want 7", deleted, err)
	}
	var left string
	if err := f.pool.QueryRow(ctx, `SELECT
		(SELECT string_agg(right(id::text,4),' ' ORDER BY id) FROM web_sessions)||' | '||
		(SELECT string_agg(right(id::text,4),' ' ORDER BY id) FROM account_sessions)||' | '||
		(SELECT string_agg(CASE WHEN state_hash=sha256('s1') THEN 's1' ELSE 's2' END,' ') FROM account_oidc_attempts)||' | '||
		(SELECT count(*) FROM login_throttles WHERE identifier_hash=sha256('recent'))::text||(SELECT count(*) FROM login_throttles)::text`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != "a003 a004 a005 | b002 b003 | s1 | 11" {
		t.Fatalf("left: %s", left)
	}
}
