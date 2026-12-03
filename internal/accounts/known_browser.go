package accounts

import (
	"context"
	"encoding/hex"
	"time"

	p "grant/internal/accountprotocol"

	"github.com/jackc/pgx/v5"
)

// Known browsers. Locking an account after wrong passwords stops guessing,
// but anyone who knows a username can keep that account locked. So a browser
// that has signed in to an account keeps a random token in a long-lived
// cookie (__Host-grant_account_browser), and while the account is locked it
// may still try the password: the guesser is held back, the person isn't.
// This is the "device cookie" defence against lockout attacks (OWASP).
//
// The token carries no session and no access: it only lets a browser try a
// password that must still be right. A browser stops being known after
// knownBrowserFailures wrong passwords in a row for that account, so a
// stolen cookie isn't a way around the lock either, and after
// knownBrowserLifetime without a sign-in. Only the token's hash is stored,
// once per account it signed in to.
const (
	knownBrowserLifetime = 365 * 24 * time.Hour
	knownBrowserFailures = 5
)

// knownBrowser reports whether token belongs to a browser known for the
// account. An empty or malformed token is simply not known.
func knownBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string) (bool, error) {
	if !p.ValidSecret(string(token)) {
		return false, nil
	}
	var known bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_known_browsers WHERE token_hash=$1 AND user_id=$2
	 AND failed_attempts<$3 AND last_signed_in_at>clock_timestamp()-make_interval(secs=>$4))`,
		digest(string(token)), userID, knownBrowserFailures, knownBrowserLifetime.Seconds()).Scan(&known)
	return known, err
}

// rememberBrowser records a password sign-in from this browser and returns
// the token it keeps: its current one if it had a valid token, so one browser
// keeps one token for every account it signs in to, or a new one.
// Browsers not seen for a year are pruned a few at a time.
func rememberBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string) (p.Secret, error) {
	if !p.ValidSecret(string(token)) {
		var err error
		if token, err = secret(); err != nil {
			return "", err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO account_known_browsers(token_hash,user_id) VALUES($1,$2)
	 ON CONFLICT(token_hash,user_id) DO UPDATE SET last_signed_in_at=clock_timestamp(),failed_attempts=0`, digest(string(token)), userID); err != nil {
		return "", err
	}
	_, err := tx.Exec(ctx, `DELETE FROM account_known_browsers WHERE (token_hash,user_id) IN (SELECT token_hash,user_id FROM account_known_browsers
	 WHERE last_signed_in_at<clock_timestamp()-make_interval(secs=>$1) LIMIT 100)`, knownBrowserLifetime.Seconds())
	return token, err
}

// failedKnownBrowser counts a wrong password from a known browser against
// that browser, not against the account: the account's lock is for everyone
// else. At knownBrowserFailures in a row the browser is forgotten, and its
// further attempts count against the account like anyone's. The attempt is
// audited like any failed sign-in.
func (s *Service) failedKnownBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string, identifier []byte, ip *p.ClientIP) error {
	var failures int
	if err := tx.QueryRow(ctx, `UPDATE account_known_browsers SET failed_attempts=failed_attempts+1 WHERE token_hash=$1 AND user_id=$2
	 RETURNING failed_attempts`, digest(string(token)), userID).Scan(&failures); err != nil {
		return err
	}
	if failures >= knownBrowserFailures {
		if _, err := tx.Exec(ctx, `DELETE FROM account_known_browsers WHERE token_hash=$1 AND user_id=$2`, digest(string(token)), userID); err != nil {
			return err
		}
	}
	return s.event(ctx, tx, "account_login.failed", "", "", map[string]string{
		"identifier_hash": hex.EncodeToString(identifier), "step": "sign_in_known_browser", "client_ip": clientAddress(ip)})
}
