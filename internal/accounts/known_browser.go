package accounts

import (
	"context"
	"encoding/hex"

	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// My account's known browsers keep their token in __Host-grant_account_browser;
// accountstate explains what a known browser may do.
const (
	knownBrowserLifetime = accountstate.KnownBrowserLifetime
	knownBrowserFailures = accountstate.KnownBrowserFailures
)

// knownBrowser reports whether token belongs to a browser known for the
// account. An empty or malformed token is simply not known.
func knownBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string) (bool, error) {
	if !p.ValidSecret(string(token)) {
		return false, nil
	}
	return accountstate.KnownBrowser(ctx, tx, digest(string(token)), userID)
}

// rememberBrowser records a password sign-in from this browser and returns
// the token it keeps: its current one if it had a valid token, so one browser
// keeps one token for every account it signs in to, or a new one.
func rememberBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string) (p.Secret, error) {
	if !p.ValidSecret(string(token)) {
		var err error
		if token, err = secret(); err != nil {
			return "", err
		}
	}
	return token, accountstate.RememberBrowser(ctx, tx, digest(string(token)), userID)
}

// failedKnownBrowser counts a wrong password from a known browser against
// that browser, and audits it like any failed sign-in.
func (s *Service) failedKnownBrowser(ctx context.Context, tx pgx.Tx, token p.Secret, userID string, identifier []byte, ip *p.ClientIP) error {
	if err := accountstate.FailedKnownBrowser(ctx, tx, digest(string(token)), userID); err != nil {
		return err
	}
	return s.event(ctx, tx, "account_login.failed", "", "", map[string]string{
		"identifier_hash": hex.EncodeToString(identifier), "step": "sign_in_known_browser", "client_ip": clientAddress(ip)})
}
