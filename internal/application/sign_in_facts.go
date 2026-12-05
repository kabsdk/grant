package application

import (
	"context"
	"crypto/sha256"
	"errors"
	"grant/internal/accountstate"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// A person's page shows what can keep them from signing in: whether they
// have chosen a password, a lockout after wrong passwords, when they last
// signed in and the sessions still open. An administrator can lift a lockout
// and end every session.

// SignInFacts are a person's sign-in state as their page shows it.
type SignInFacts struct {
	// PasswordChosenAt is when they last chose a password through Grant.
	PasswordChosenAt *time.Time
	// WelcomeSentAt is when a still-open link to choose a first password
	// was made.
	WelcomeSentAt *time.Time
	// Locks are the sign-ins wrong passwords have locked for now.
	Locks []SignInLock
	// LastSignIn is the latest sign-in to Management or My account, and
	// LastSignInWhere which one it was.
	LastSignIn      *time.Time
	LastSignInWhere string
	// Sessions counts the open sessions in both.
	Sessions int
	// SingleSignOn is "linked"; "allowed", when a root owner let a first
	// single sign-on link to them until LinkAllowedUntil; "held", when they
	// administer something, so a first one won't link without that; "open",
	// when it links at their first one; or empty while nobody uses single
	// sign-on.
	SingleSignOn     string
	LinkAllowedUntil *time.Time
}

// SignInLock is one locked sign-in: Where is "My account" or "Management".
type SignInLock struct {
	Where    string
	Until    time.Time
	Failures int
}

// accountThrottleKey and managementThrottleKey are the lockout keys My
// account and Management keep for a username (accounts.throttleKey and
// loginIdentifierDigest).
func accountThrottleKey(username string) []byte {
	sum := sha256.Sum256([]byte("portal:" + strings.ToLower(strings.TrimSpace(username))))
	return sum[:]
}

func managementThrottleKey(username string) []byte { return loginIdentifierDigest(username) }

// PersonSignIn reads a person's sign-in facts, for those who manage them.
// Retiring someone deletes their entry, password and all, so a password
// counts only when it was chosen after their last retirement.
func (s *Service) PersonSignIn(ctx context.Context, userID string) (SignInFacts, error) {
	var out SignInFacts
	if err := authorizeObject(ctx, s.pool, ActionManageUsers, "user", userID); err != nil {
		return out, err
	}
	var username string
	var linked, anyLinked bool
	err := s.pool.QueryRow(ctx, `SELECT u.username,
		(SELECT max(operation.completed_at) `+accountstate.PasswordsSinceRetirement+`),
		(SELECT max(workflow.created_at) FROM account_workflows workflow WHERE workflow.user_id=u.id
			AND workflow.purpose='enrollment' AND workflow.ended_at IS NULL AND workflow.expires_at>clock_timestamp()),
		(SELECT count(*) FROM account_sessions session WHERE session.user_id=u.id AND session.family='account'
			AND session.revoked_at IS NULL AND session.idle_expires_at>clock_timestamp() AND session.absolute_expires_at>clock_timestamp())
		+(SELECT count(*) FROM web_sessions session WHERE session.user_id=u.id
			AND session.revoked_at IS NULL AND session.idle_expires_at>clock_timestamp() AND session.absolute_expires_at>clock_timestamp())
		,u.oidc_issuer IS NOT NULL,CASE WHEN u.oidc_link_allowed_until>clock_timestamp() THEN u.oidc_link_allowed_until END,
		EXISTS(SELECT 1 FROM users other WHERE other.oidc_issuer IS NOT NULL)
		FROM users u WHERE u.id=$1`, userID).Scan(&username, &out.PasswordChosenAt, &out.WelcomeSentAt, &out.Sessions,
		&linked, &out.LinkAllowedUntil, &anyLinked)
	if err != nil {
		return out, databaseError(scanNotFound(err, "user"), "user")
	}
	switch {
	case linked:
		out.SingleSignOn = "linked"
	case out.LinkAllowedUntil != nil:
		out.SingleSignOn = "allowed"
	case s.signInMethod == SignInOIDC || anyLinked:
		administers, err := accountstate.Administers(ctx, s.pool, userID)
		if err != nil {
			return out, err
		}
		out.SingleSignOn = map[bool]string{true: "held", false: "open"}[administers]
	}
	var eventType string
	// Kept apart from the sign-in events, which history deletes after a while.
	err = s.pool.QueryRow(ctx, `SELECT signed_in_at,event_type FROM last_sign_ins WHERE user_id=$1`, userID).Scan(&out.LastSignIn, &eventType)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, databaseError(err, "history")
	}
	out.LastSignInWhere = map[string]string{"web_session.created": "Management", "account_session.created": "My account"}[eventType]
	for _, place := range []struct {
		where string
		key   []byte
	}{{"My account", accountThrottleKey(username)}, {"Management", managementThrottleKey(username)}} {
		lock := SignInLock{Where: place.where}
		err := s.pool.QueryRow(ctx, `SELECT locked_until,failed_attempts FROM login_throttles
			WHERE identifier_hash=$1 AND locked_until>clock_timestamp()`, place.key).Scan(&lock.Until, &lock.Failures)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return out, databaseError(err, "user")
		}
		out.Locks = append(out.Locks, lock)
	}
	return out, nil
}

// signInTarget authorizes an administrator acting on a person's sign-in, as
// for a reset link, and returns their username.
func signInTarget(ctx context.Context, tx pgx.Tx, userID string) (string, error) {
	var username, kind string
	var breakGlass bool
	err := tx.QueryRow(ctx, `SELECT username,kind,is_break_glass FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&username, &kind, &breakGlass)
	if err != nil {
		return "", databaseError(scanNotFound(err, "user"), "user")
	}
	if err := authorizeObject(ctx, tx, ActionManageUsers, "user", userID); err != nil {
		return "", err
	}
	if err := authorizeAccountOf(ctx, tx, userID); err != nil {
		return "", err
	}
	if kind != UserKindPerson || breakGlass {
		return "", &AppError{Kind: KindConflict, Message: "only a person's sign-in can be changed here"}
	}
	return username, nil
}

// UnlockSignIn lifts a lockout after wrong passwords, in My account and in
// Management, so the person can try again at once. It forgets the wrong
// passwords too. It reports whether anything was locked.
func (s *Service) UnlockSignIn(ctx context.Context, userID string) (bool, error) {
	if !historyCursor.MatchString(userID) {
		return false, &AppError{Kind: KindNotFound, Message: "user was not found"}
	}
	unlocked := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		username, err := signInTarget(ctx, tx, userID)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM login_throttles WHERE identifier_hash=ANY($1) AND locked_until>clock_timestamp()`,
			[][]byte{accountThrottleKey(username), managementThrottleKey(username)})
		if err != nil {
			return databaseError(err, "user")
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		unlocked = true
		return s.recordGeneric(ctx, tx, "sign_in.unlocked", map[string]string{"user_id": userID})
	})
	return unlocked, err
}

// EndSessions signs a person out of Management and My account everywhere.
// It reports how many sessions ended. Their password is unchanged, so they
// can sign in again.
func (s *Service) EndSessions(ctx context.Context, userID string) (int, error) {
	if !historyCursor.MatchString(userID) {
		return 0, &AppError{Kind: KindNotFound, Message: "user was not found"}
	}
	ended := 0
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := signInTarget(ctx, tx, userID); err != nil {
			return err
		}
		for _, query := range []string{
			`UPDATE account_sessions SET revoked_at=transaction_timestamp() WHERE user_id=$1 AND family='account' AND revoked_at IS NULL
				AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp()`,
			`UPDATE web_sessions SET revoked_at=transaction_timestamp() WHERE user_id=$1 AND revoked_at IS NULL
				AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp()`,
		} {
			tag, err := tx.Exec(ctx, query, userID)
			if err != nil {
				return databaseError(err, "user")
			}
			ended += int(tag.RowsAffected())
		}
		if ended == 0 {
			return nil
		}
		return s.recordGeneric(ctx, tx, "sign_in.sessions_ended", map[string]string{"user_id": userID, "sessions": strconv.Itoa(ended)})
	})
	return ended, err
}
