package application

import (
	"context"
	"time"
)

// Monitoring is what an alert needs to know about Grant's background work.
type Monitoring struct {
	SyncStatus      string
	SyncLastSuccess *time.Time
	// SyncLastDuration is how long the last finished run took, in seconds;
	// nil before the first.
	SyncLastDuration *float64
	// PasswordRulesApplied is nil without My account, which applies them.
	PasswordRulesApplied *bool
	MailWaiting          int
	MailFailed           int
	// BreakGlassSignIns counts administrator's sign-ins since this process
	// started.
	BreakGlassSignIns int64
}

// Monitoring reads the state monitoring alerts on. It reveals no names, so it
// needs no authority, like health and readiness.
func (s *Service) Monitoring(ctx context.Context) (Monitoring, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out := Monitoring{BreakGlassSignIns: breakGlassSignIns.Load()}
	if err := s.pool.QueryRow(ctx, `SELECT state.status,state.last_success_at,extract(epoch FROM run.finished_at-run.started_at)::float8
		FROM ldap_reconciler_state state LEFT JOIN ldap_reconciliation_runs run ON run.id=state.last_run_id WHERE state.singleton`).
		Scan(&out.SyncStatus, &out.SyncLastSuccess, &out.SyncLastDuration); err != nil {
		return out, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN ('queued','leased','retrying')),
		count(*) FILTER (WHERE state='failed') FROM account_mail_outbox`).Scan(&out.MailWaiting, &out.MailFailed); err != nil {
		return out, err
	}
	if s.personVerification != nil {
		policy, err := s.PersonPasswordPolicy(ctx)
		if err != nil {
			return out, err
		}
		applied := policy.Projected()
		out.PasswordRulesApplied = &applied
	}
	return out, nil
}
