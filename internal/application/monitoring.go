package application

import (
	"context"
	"time"
)

// Monitoring is what an alert needs to know about Grant's background work.
type Monitoring struct {
	SyncStatus      string
	SyncLastSuccess *time.Time
	// PasswordRulesApplied is nil without My account, which applies them.
	PasswordRulesApplied *bool
	MailWaiting          int
	MailFailed           int
}

// Monitoring reads the state monitoring alerts on. It reveals no names, so it
// needs no authority, like health and readiness.
func (s *Service) Monitoring(ctx context.Context) (Monitoring, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var out Monitoring
	if err := s.pool.QueryRow(ctx, `SELECT status,last_success_at FROM ldap_reconciler_state WHERE singleton`).
		Scan(&out.SyncStatus, &out.SyncLastSuccess); err != nil {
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
