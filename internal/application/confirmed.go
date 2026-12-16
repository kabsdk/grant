package application

import (
	"context"
	"time"

	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// ConfirmedFor is how long signing in to Management (at the provider, with
// single sign-on), or confirming it's them since, lets a person do sensitive
// things there: change who owns a domain, give or end a delegation, see a
// service account's password, make a reset link or an API token, allow an
// administrator's single sign-on link, and agree to what directory sync
// deletes. OWASP's ASVS asks for re-authentication before sensitive actions;
// the window is Grant's own number.
const ConfirmedFor = 10 * time.Minute

// requireConfirmed refuses a sensitive change made from a Management session
// whose person hasn't proved it's them within ConfirmedFor. API tokens, the
// command line and Grant itself aren't asked.
func requireConfirmed(ctx context.Context, tx pgx.Tx) error {
	kind, session := change.Credential(ctx)
	if kind != credentialWebSession || session == "" {
		return nil
	}
	var confirmed bool
	if err := tx.QueryRow(ctx, `SELECT COALESCE(confirmed_at>transaction_timestamp()-$2*interval '1 second',false)
		FROM web_sessions WHERE id=$1`, session, int64(ConfirmedFor/time.Second)).Scan(&confirmed); err != nil {
		return err
	}
	if !confirmed {
		return &AppError{Kind: KindUnconfirmed, Message: "confirm it's you first"}
	}
	return nil
}

// ConfirmWebSession checks the password of the person at the Management
// session that asks: their directory password, or administrator's
// admin_password. A right one confirms the session for ConfirmedFor; a wrong
// one counts as a wrong password at sign-in does. A session signed in with
// single sign-on confirms with BeginOIDCConfirm.
func (s *Service) ConfirmWebSession(ctx context.Context, attempt PasswordAttempt) error {
	kind, session := change.Credential(ctx)
	if kind != credentialWebSession || session == "" {
		return &AppError{Kind: KindUnauthorized, Message: "sign in first"}
	}
	var username, credentialType string
	if err := s.pool.QueryRow(ctx, `SELECT u.username,session.credential_type FROM web_sessions session
		JOIN users u ON u.id=session.user_id WHERE session.id=$1 AND session.revoked_at IS NULL`, session).Scan(&username, &credentialType); err != nil {
		return err
	}
	attempt.Username, attempt.confirm = username, session
	ctx = WithVisitor(ctx, attempt.Address)
	var err error
	switch credentialType {
	case credentialBuiltin:
		_, err = s.loginBuiltin(ctx, attempt)
	case credentialLDAP:
		_, err = s.loginLDAP(ctx, attempt)
	default:
		return &AppError{Kind: KindValidation, Message: "confirm with single sign-on"}
	}
	return err
}

// confirmSession marks session, userID's and signed in with credentialType,
// as confirmed at the time given.
func (s *Service) confirmSession(ctx context.Context, tx pgx.Tx, session, userID, credentialType string, at time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE web_sessions SET confirmed_at=LEAST($4::timestamptz,transaction_timestamp())
		WHERE id=$1 AND user_id=$2 AND credential_type=$3 AND revoked_at IS NULL`, session, userID, credentialType, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return &AppError{Kind: KindUnauthorized, Message: "sign-in authority changed; sign in again"}
	}
	return s.recordGeneric(ctx, tx, "web_session.confirmed", map[string]string{"user_id": userID})
}
