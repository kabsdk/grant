package application

import (
	"context"
	"time"
)

// Every IAM administrator has at most one API token, which lasts at most a
// day. These wrappers are the narrow CLI boundary for the built-in recovery
// administrator; the UI uses the shared token commands.

// AdministratorTokenLifetime is how long the administrator's token lasts.
const AdministratorTokenLifetime = 24 * time.Hour

const administratorTokenName = "break-glass"

// AdministratorTokenStatus describes the administrator's valid token without
// the token itself.
type AdministratorTokenStatus struct {
	ID, Name, Comment, Hint string
	CreatedAt, ExpiresAt    time.Time
}

// AdministratorToken returns the administrator's valid token, if any.
func (s *Service) AdministratorToken(ctx context.Context) (*AdministratorTokenStatus, error) {
	userID, err := s.administratorID(ctx)
	if err != nil {
		return nil, err
	}
	inventory, err := s.ListAPITokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	for _, token := range inventory.Tokens {
		if token.Status == "active" && token.ExpiresAt != nil {
			return &AdministratorTokenStatus{ID: token.ID, Name: token.Name, Comment: token.Comment, Hint: token.Hint,
				CreatedAt: token.CreatedAt, ExpiresAt: *token.ExpiresAt}, nil
		}
	}
	return nil, nil
}

// CreateAdministratorToken makes the administrator's API token. It refuses
// while another one is still valid: revoke that first.
func (s *Service) CreateAdministratorToken(ctx context.Context, metadata ...string) (IssuedToken, error) {
	userID, err := s.administratorID(ctx)
	if err != nil {
		return IssuedToken{}, err
	}
	name, comment := "", ""
	if len(metadata) > 0 {
		name = metadata[0]
	}
	if len(metadata) > 1 {
		comment = metadata[1]
	}
	if name == "" {
		name = administratorTokenName
	}
	lifetime := AdministratorTokenLifetime
	return s.CreateAPIToken(ctx, CreateAPIToken{UserID: userID, Name: name, Comment: comment, Lifetime: &lifetime})
}

// RevokeAdministratorToken ends the administrator's API token at once. It
// reports whether there was one.
func (s *Service) RevokeAdministratorToken(ctx context.Context) (bool, error) {
	userID, err := s.administratorID(ctx)
	if err != nil {
		return false, err
	}
	inventory, err := s.ListAPITokens(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, token := range inventory.Tokens {
		if token.Status == "active" {
			return s.RevokeAPIToken(ctx, userID, token.ID)
		}
	}
	return false, nil
}

func (s *Service) administratorID(ctx context.Context) (string, error) {
	var userID string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1 AND is_break_glass`, BreakGlassUsername).Scan(&userID)
	return userID, databaseError(scanNotFound(err, "the break-glass administrator; start grant serve once to create it"), "user")
}
