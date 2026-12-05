package application

import "context"

// Offboarding is what Grant knows is left to close after a person was
// disabled or retired, beyond the directory, which the page reads itself.
type Offboarding struct {
	// PasswordsSeen are the service accounts whose password they were shown
	// and that nobody has changed since.
	PasswordsSeen []string
	// TokensIssued are the service accounts with a valid API token they
	// issued.
	TokensIssued []string
}

// PersonOffboarding is for those who manage the person.
func (s *Service) PersonOffboarding(ctx context.Context, userID string) (Offboarding, error) {
	var out Offboarding
	if err := authorizeObject(ctx, s.pool, ActionManageUsers, "user", userID); err != nil {
		return out, err
	}
	err := s.pool.QueryRow(ctx, `SELECT
		ARRAY(SELECT DISTINCT account.username FROM audit_events shown
			JOIN users account ON account.id::text=shown.payload->>'user_id' AND account.status<>'retired'
			WHERE shown.event_type='service_password.shown' AND shown.actor_user_id=$1
			AND NOT EXISTS (SELECT 1 FROM audit_events changed WHERE changed.event_type='service_password.changed'
				AND changed.payload->>'user_id'=shown.payload->>'user_id' AND changed.occurred_at>shown.occurred_at)
			ORDER BY 1),
		ARRAY(SELECT DISTINCT account.username FROM api_tokens token JOIN users account ON account.id=token.user_id
			WHERE token.issued_by_user_id=$1 AND token.user_id<>$1 AND token.revoked_at IS NULL
			AND (token.expires_at IS NULL OR token.expires_at>clock_timestamp()) ORDER BY 1)`, userID).
		Scan(&out.PasswordsSeen, &out.TokensIssued)
	return out, databaseError(err, "user")
}
