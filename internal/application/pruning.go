package application

import (
	"context"
	"time"
)

// pruneAfter is how long after a sign-in lock's failures are forgotten, or a
// session ends, its row is deleted. Nothing reads such rows: History keeps
// the sign-ins and sign-outs.
const pruneAfter = 24 * time.Hour

// OIDC attempts, then sessions, so what each named can go in the same run. A
// session that a link, an OIDC attempt or a My account session still names
// stays until that row is gone.
var pruneStatements = []string{
	`DELETE FROM login_throttles WHERE identifier_hash IN (SELECT identifier_hash FROM login_throttles
	 WHERE COALESCE(last_failed_at,'-infinity')<clock_timestamp()-make_interval(secs=>$1)
	 AND COALESCE(locked_until,'-infinity')<clock_timestamp() LIMIT 1000)`,
	`DELETE FROM account_oidc_attempts WHERE id IN (SELECT id FROM account_oidc_attempts
	 WHERE expires_at<clock_timestamp()-make_interval(secs=>$1) LIMIT 1000)`,
	`DELETE FROM account_sessions WHERE id IN (SELECT id FROM account_sessions session
	 WHERE LEAST(idle_expires_at,COALESCE(revoked_at,'infinity'))<clock_timestamp()-make_interval(secs=>$1)
	 AND NOT EXISTS(SELECT 1 FROM account_tokens token WHERE token.session_id=session.id)
	 AND NOT EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.session_id=session.id)
	 AND NOT EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.initiating_session_id=session.id)
	 LIMIT 1000)`,
	`DELETE FROM web_sessions WHERE id IN (SELECT id FROM web_sessions session
	 WHERE LEAST(idle_expires_at,COALESCE(revoked_at,'infinity'))<clock_timestamp()-make_interval(secs=>$1)
	 AND NOT EXISTS(SELECT 1 FROM account_sessions child WHERE child.parent_web_session_id=session.id)
	 LIMIT 1000)`,
}

// PruneExpired deletes sign-in locks, My account's single sign-on attempts and
// sessions of both sites a day after they end, a thousand rows a statement, and says how many it deleted.
func (s *Service) PruneExpired(ctx context.Context) (int, error) {
	total := 0
	for _, statement := range pruneStatements {
		for {
			tag, err := s.pool.Exec(ctx, statement, pruneAfter.Seconds())
			if err != nil {
				return total, err
			}
			total += int(tag.RowsAffected())
			if tag.RowsAffected() < 1000 {
				break
			}
		}
	}
	return total, nil
}
