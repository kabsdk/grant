package accountstate

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// The sign-in lock, which My account and management share, each with keys of
// its own. The first LockFreeFailures wrong passwords for a name cost
// nothing; each one after that locks the name for twice as long as the one
// before, from 1 minute up to an hour. The failures are forgotten a day
// after the last one, not when someone signs in: a sign-in proves the person
// knows the password, not that nobody else is guessing at it. A guesser who
// keeps at it gets about LockFreeFailures + 6 + 24 tries a day per name; a
// person who mistypes is kept out for a minute or two at most, and never
// from a browser they have signed in with (KnownBrowser).
//
// Callers count inside a lease on the name (AcquirePassword or
// AcquireSignIn), so attempts at one name run one at a time and the lock
// can't be raced past.
const (
	LockFreeFailures = 4
	lockMax          = time.Hour
	lockMemory       = 24 * time.Hour
)

// LockFor is how long the failures-th failure in a row locks the name.
func LockFor(failures int) time.Duration {
	if failures <= LockFreeFailures {
		return 0
	}
	lock := time.Minute
	for i := LockFreeFailures + 1; i < failures && lock < lockMax; i++ {
		lock *= 2
	}
	return min(lock, lockMax)
}

// LockedUntil is when the name with this throttle key unlocks, or the zero
// time if it isn't locked now.
func LockedUntil(ctx context.Context, tx pgx.Tx, identifier []byte) (time.Time, error) {
	var until time.Time
	err := tx.QueryRow(ctx, `SELECT locked_until FROM login_throttles WHERE identifier_hash=$1 AND locked_until>clock_timestamp()`, identifier).Scan(&until)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	return until, err
}

// CountFailure counts a wrong password for the name and locks it as LockFor
// says.
func CountFailure(ctx context.Context, tx pgx.Tx, identifier []byte) error {
	var failures int
	err := tx.QueryRow(ctx, `INSERT INTO login_throttles(identifier_hash,failed_attempts,last_failed_at) VALUES($1,1,clock_timestamp())
	 ON CONFLICT(identifier_hash) DO UPDATE SET failed_attempts=CASE WHEN login_throttles.last_failed_at<clock_timestamp()-make_interval(secs=>$2)
	 THEN 1 ELSE login_throttles.failed_attempts+1 END,last_failed_at=clock_timestamp() RETURNING failed_attempts`,
		identifier, lockMemory.Seconds()).Scan(&failures)
	if err != nil {
		return err
	}
	if lock := LockFor(failures); lock > 0 {
		_, err = tx.Exec(ctx, `UPDATE login_throttles SET locked_until=clock_timestamp()+make_interval(secs=>$2) WHERE identifier_hash=$1`,
			identifier, lock.Seconds())
	}
	return err
}

// Known browsers. Locking a name after wrong passwords stops guessing, but
// anyone who knows a username can keep it locked. So a browser that has
// signed in to an account keeps a random token in a long-lived cookie, and
// while the name is locked it may still try the password: the guesser is
// held back, the person isn't. This is the "device cookie" defence against
// lockout attacks (OWASP).
//
// The token carries no session and no access: it only lets a browser try a
// password that must still be right. A browser stops being known after
// KnownBrowserFailures wrong passwords in a row for that account, so a
// stolen cookie isn't a way around the lock either, and after
// KnownBrowserLifetime without a sign-in. Only the token's hash is stored,
// once per account it signed in to.
const (
	KnownBrowserLifetime = 365 * 24 * time.Hour
	KnownBrowserFailures = 5
)

// KnownBrowser reports whether the token with this hash belongs to a browser
// known for the account.
func KnownBrowser(ctx context.Context, tx pgx.Tx, tokenHash []byte, userID string) (bool, error) {
	var known bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_known_browsers WHERE token_hash=$1 AND user_id=$2
	 AND failed_attempts<$3 AND last_signed_in_at>clock_timestamp()-make_interval(secs=>$4))`,
		tokenHash, userID, KnownBrowserFailures, KnownBrowserLifetime.Seconds()).Scan(&known)
	return known, err
}

// RememberBrowser records a password sign-in from the browser with this
// token. Browsers not seen for a year are pruned a few at a time.
func RememberBrowser(ctx context.Context, tx pgx.Tx, tokenHash []byte, userID string) error {
	if _, err := tx.Exec(ctx, `INSERT INTO account_known_browsers(token_hash,user_id) VALUES($1,$2)
	 ON CONFLICT(token_hash,user_id) DO UPDATE SET last_signed_in_at=clock_timestamp(),failed_attempts=0`, tokenHash, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM account_known_browsers WHERE (token_hash,user_id) IN (SELECT token_hash,user_id FROM account_known_browsers
	 WHERE last_signed_in_at<clock_timestamp()-make_interval(secs=>$1) LIMIT 100)`, KnownBrowserLifetime.Seconds())
	return err
}

// FailedKnownBrowser counts a wrong password from a known browser against
// that browser, not against the account: the account's lock is for everyone
// else. At KnownBrowserFailures in a row the browser is forgotten, and its
// further attempts count against the account like anyone's.
func FailedKnownBrowser(ctx context.Context, tx pgx.Tx, tokenHash []byte, userID string) error {
	var failures int
	if err := tx.QueryRow(ctx, `UPDATE account_known_browsers SET failed_attempts=failed_attempts+1 WHERE token_hash=$1 AND user_id=$2
	 RETURNING failed_attempts`, tokenHash, userID).Scan(&failures); err != nil {
		return err
	}
	if failures < KnownBrowserFailures {
		return nil
	}
	_, err := tx.Exec(ctx, `DELETE FROM account_known_browsers WHERE token_hash=$1 AND user_id=$2`, tokenHash, userID)
	return err
}

// ErrDirectoryUnavailable wraps a password check the directory couldn't
// answer, as opposed to one it refused: it says nothing about the password,
// so it is never counted as a wrong one.
var ErrDirectoryUnavailable = errors.New("the directory can't be reached")
