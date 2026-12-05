package application

import (
	"context"
	"time"
)

// MailState is account email that waits or that Grant gave up on, for root
// owners: Waiting counts what is queued or being retried, GaveUp what
// failed, or expired after a try, in the last 7 days, and Problems lists the
// newest it gave up on and the newest waiting ones tried at least once.
type MailState struct {
	Waiting, GaveUp int
	Problems        []MailProblem
}

// MailProblem is one message: to whom, what it was, and the relay's last
// answer. NextAttempt is set while Grant still tries.
type MailProblem struct {
	At                       time.Time
	Username, Purpose, Error string
	Attempts                 int
	NextAttempt              *time.Time
}

// mailPurposes names each kind of account email.
var mailPurposes = map[string]string{
	"current_verification": "Verify email", "new_mailbox": "Approve new email address",
	"email_change_notice": "Approve email change", "email_change_completed_new": "Email changed",
	"email_change_completed_old": "Email changed", "enrollment": "Welcome", "recovery": "Forgot password link",
	"recovery_completed": "Password reset", "password_changed": "Password changed",
	"reset_blocked_notice": "Forgot password refused", "reset_link_notice": "Reset link made",
	"access_ending_notice": "Access ending", "request_waiting_notice": "Request waiting",
	"request_decided_notice": "Request decided", "email_changed_notice": "Email changed by an administrator",
	"oidc_linked_notice": "Single sign-on linked",
}

// gaveUp is mail Grant gave up on in the last 7 days. One that expired before
// its first try had nothing to fail: its link or notice was replaced.
const gaveUp = `(mail.state='failed' OR mail.state='expired' AND mail.attempts>0) AND mail.created_at>clock_timestamp()-interval '7 days'`

func (s *Service) MailState(ctx context.Context) (MailState, error) {
	var out MailState
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err != nil {
		return out, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE mail.state IN ('queued','leased','retrying')),
		count(*) FILTER (WHERE `+gaveUp+`) FROM account_mail_outbox mail`).Scan(&out.Waiting, &out.GaveUp); err != nil {
		return out, err
	}
	rows, err := s.pool.Query(ctx, `SELECT mail.created_at,person.username,mail.purpose,mail.last_error,mail.attempts,
		CASE WHEN mail.state IN ('queued','leased','retrying') THEN mail.next_attempt_at END
		FROM account_mail_outbox mail JOIN users person ON person.id=mail.user_id
		WHERE mail.attempts>0 AND mail.state IN ('queued','leased','retrying') OR `+gaveUp+`
		ORDER BY mail.created_at DESC LIMIT 10`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var p MailProblem
		if err := rows.Scan(&p.At, &p.Username, &p.Purpose, &p.Error, &p.Attempts, &p.NextAttempt); err != nil {
			return out, err
		}
		if label, ok := mailPurposes[p.Purpose]; ok {
			p.Purpose = label
		}
		out.Problems = append(out.Problems, p)
	}
	return out, rows.Err()
}
