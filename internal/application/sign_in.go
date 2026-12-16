package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"grant/internal/clock"
	"log"
	"strconv"
	"strings"
	"time"

	"grant/internal/accountstate"
	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

const (
	SignInLDAP = "ldap"
	SignInOIDC = "oidc"

	credentialBuiltin = "builtin_password"
	credentialLDAP    = "ldap_password"
	credentialOIDC    = "oidc"
	// credentialWebSession is how a Management session's changes name it.
	credentialWebSession = "web_session"

	oidcAttemptLifetime = 10 * time.Minute
)

// LDAPPasswordVerifier contains only the LDAP protocol work. The application
// decides whether the username is an active person and owns lockout, sessions,
// and history.
type LDAPPasswordVerifier interface {
	VerifyPassword(context.Context, string, string) error
}

type OIDCIdentity struct {
	Issuer   string
	Subject  string
	Username string
	// SignedInAt is when the person last signed in at the provider, which may
	// reuse that sign-in; zero if the provider didn't say.
	SignedInAt time.Time
}

// OIDCIdentityProvider performs discovery, authorization URL construction,
// code exchange, and ID-token verification. It never decides what a Grant
// user may do.
type OIDCIdentityProvider interface {
	// AuthorizationURL fails while the provider hasn't been reached. maxAge,
	// unless 0, asks the provider to sign the person in again if they last
	// did longer ago than that.
	AuthorizationURL(state, nonce, codeChallenge string, maxAge time.Duration) (string, error)
	// ExchangeAndVerify redeems a code for the attempt begun at the time
	// given, and refuses a sign-in older than maxAge, unless 0, allowed then.
	ExchangeAndVerify(ctx context.Context, code, verifier, nonce string, startedAt time.Time, maxAge time.Duration) (OIDCIdentity, error)
}

// OIDCSignIn sends the browser to the provider. The site must tie State to that
// browser and check it at the callback, or someone could send a person their
// own callback link and have them signed in as somebody else.
type OIDCSignIn struct {
	URL   string
	State string
}

// ConfigureSignIn installs the configured protocol adapters and revokes every
// affected authentication authority when the method or registration changes.
// configurationID contains only non-secret identity/registration settings.
func (s *Service) ConfigureSignIn(ctx context.Context, method string, ldapPassword LDAPPasswordVerifier, oidcIdentity OIDCIdentityProvider, configurationID ...string) error {
	switch method {
	case "":
	case SignInLDAP:
		if ldapPassword == nil {
			return errors.New("LDAP sign-in requires an LDAP password verifier")
		}
	case SignInOIDC:
		if oidcIdentity == nil {
			return errors.New("OIDC sign-in requires an OIDC identity provider")
		}
	default:
		return fmt.Errorf("unsupported sign-in method %q", method)
	}
	allowed := ""
	if method == SignInLDAP {
		allowed = credentialLDAP
	} else if method == SignInOIDC {
		allowed = credentialOIDC
	}
	if len(configurationID) > 1 {
		return errors.New("supply at most one sign-in configuration identity")
	}
	identity := method
	if len(configurationID) == 1 {
		identity += "\x00" + configurationID[0]
	}
	var revision int64
	err := s.transact(ctx, func(tx pgx.Tx) error {
		// No global state lock is held while waiting for user exclusions.
		// Configuration changes revoke all sign-in attempts; account changes
		// are fenced separately for the affected person.
		rows, err := tx.Query(ctx, `SELECT id::text FROM users ORDER BY id`)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if err := accountstate.LockUsers(ctx, tx, ids...); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users ORDER BY id FOR UPDATE`); err != nil {
			return err
		}
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT method<>$1 OR configuration_hash<>$2 FROM account_sign_in_state FOR UPDATE`, method, secretDigest(identity)).Scan(&changed); err != nil {
			return err
		}
		if changed {
			if err := tx.QueryRow(ctx, `UPDATE account_sign_in_state SET method=$1,configuration_hash=$2,
				revision=revision+1,oidc_attempt_version=oidc_attempt_version+1 RETURNING revision`, method, secretDigest(identity)).Scan(&revision); err != nil {
				return err
			}
			for _, query := range []string{
				`UPDATE account_sessions SET revoked_at=transaction_timestamp() WHERE revoked_at IS NULL AND family NOT IN ('reset','enrollment')`,
				`UPDATE account_tokens SET revoked_at=transaction_timestamp() WHERE purpose='fresh_email' AND revoked_at IS NULL AND consumed_at IS NULL`,
				`UPDATE account_oidc_attempts SET revoked_at=transaction_timestamp() WHERE revoked_at IS NULL AND consumed_at IS NULL`,
				`DELETE FROM oidc_sign_in_attempts`,
				`UPDATE web_sessions SET revoked_at=transaction_timestamp() WHERE revoked_at IS NULL AND credential_type<>'builtin_password'`,
			} {
				if _, err := tx.Exec(ctx, query); err != nil {
					return err
				}
			}
			if err := s.recordGeneric(ctx, tx, "sign_in.changed", map[string]string{"method": method}); err != nil {
				return err
			}
		} else if err := tx.QueryRow(ctx, `SELECT revision FROM account_sign_in_state`).Scan(&revision); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE web_sessions session SET revoked_at=transaction_timestamp()
			FROM users user_account WHERE session.user_id=user_account.id AND session.revoked_at IS NULL
			AND NOT (user_account.username=$2 AND session.credential_type=$3)
			AND NOT ($1<>'' AND session.credential_type=$1)`, allowed, BreakGlassUsername, credentialBuiltin)
		return err
	})
	if err == nil {
		s.signInMethod, s.signInRevision = method, revision
		s.ldapPassword, s.oidcIdentity = ldapPassword, oidcIdentity
	}
	return err
}

// PasswordAttempt is one try at one of management's password forms.
type PasswordAttempt struct {
	Username, Password string
	// Address is the visitor's address, read behind
	// management_ui.trusted_proxies; empty when it isn't known.
	Address string
	// KnownBrowser is the token the browser kept from an earlier sign-in,
	// or empty.
	KnownBrowser string
	// confirm is the session whose person is confirming it's still them,
	// instead of signing in.
	confirm string
}

// SignIn is the normal password form. It is LDAP-only and deliberately
// refuses the recovery administrator, whose password is accepted only by
// SignInBreakGlass and /login/break-glass.
func (s *Service) SignIn(ctx context.Context, attempt PasswordAttempt) (WebSession, error) {
	ctx = WithVisitor(ctx, attempt.Address)
	// Usernames are lowercase, so "Alice" signs in as alice.
	attempt.Username = strings.ToLower(strings.TrimSpace(attempt.Username))
	// Neither refusal looks at a password, so neither counts as an attempt:
	// otherwise this form could lock the recovery account without one guess.
	if attempt.Username == BreakGlassUsername || s.signInMethod != SignInLDAP {
		return s.failedPasswordSignIn(ctx, credentialBuiltin, attempt.Username, false)
	}
	return s.loginLDAP(ctx, attempt)
}

// SignInBreakGlass is the recovery form. Its attempts are counted for the
// visitor's address, so wrong guesses from elsewhere cannot keep the
// administrator out of it.
func (s *Service) SignInBreakGlass(ctx context.Context, attempt PasswordAttempt) (WebSession, error) {
	return s.loginBuiltin(WithVisitor(ctx, attempt.Address), attempt)
}

// transactor runs a transaction: on the pool, or on a connection a sign-in
// already holds.
type transactor func(context.Context, func(pgx.Tx) error) error

// leaseTransactor runs transactions on a lease's connection. The lease
// keeps one pooled connection until a sign-in is over, so the rest of it
// runs there: taking a second one while holding the first let a pool's
// worth of simultaneous sign-ins wait for each other forever.
func leaseTransactor(lease *accountstate.Lease) transactor {
	return func(ctx context.Context, fn func(pgx.Tx) error) error {
		return lease.Transact(ctx, func(_ context.Context, tx pgx.Tx) error { return fn(tx) })
	}
}

// errSignInUnavailable is what a sign-in says when the directory can't
// check the password: nothing is counted, and trying again later works.
var errSignInUnavailable = &AppError{Kind: KindUnavailable, Message: "Sign-in isn't available right now: Grant can't reach the directory. Try again in a few minutes."}

// loginLDAP checks a directory password. Attempts at one name run one at a
// time inside a lease, which also holds off a password write meanwhile; the
// name's lock and its known browsers are accountstate's, under management's
// own keys, apart from My account's.
func (s *Service) loginLDAP(ctx context.Context, attempt PasswordAttempt) (WebSession, error) {
	username := strings.TrimSpace(attempt.Username)
	identifier := loginIdentifierDigest(username)
	if s.signInMethod != SignInLDAP || s.ldapPassword == nil {
		log.Printf("LDAP sign-in refused: LDAP sign-in is not configured")
		return s.failedSignIn(ctx, credentialLDAP, identifier, false)
	}
	// Empty passwords never cross the protocol boundary. LDAP calls these
	// unauthenticated binds and some servers answer them successfully.
	if attempt.Password == "" {
		return s.failedSignIn(ctx, credentialLDAP, identifier, false)
	}
	if err := s.admitAddress(ctx, attempt.Address); err != nil {
		return WebSession{}, err
	}

	var principal Principal
	var status, kind string
	var snapshot accountstate.State
	err := s.pool.QueryRow(ctx, `SELECT u.id::text,username,status,kind,security.credential_version,
		security.lifecycle_version,configuration.revision FROM users u
		JOIN account_security_state security ON security.user_id=u.id CROSS JOIN account_sign_in_state configuration
		WHERE username=$1`, username).
		Scan(&principal.UserID, &principal.Username, &status, &kind, &snapshot.CredentialVersion, &snapshot.LifecycleVersion, &snapshot.SignInRevision)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return WebSession{}, err
	}
	found := err == nil
	eligible := found && status == "active" && kind == UserKindPerson && principal.Username != BreakGlassUsername
	// What people type in the username field is sometimes a password, so
	// the log names only usernames that are Grant users'.
	who := "an unknown username"
	if found {
		who = strconv.Quote(username)
	}
	// An eligible person's lease also holds off a password write, so an
	// old-password bind during a claimed LDAP write can't create a session
	// carrying the already-incremented credential version. Any other name
	// takes an equivalent lease, so it costs the same and timing doesn't
	// tell which names exist.
	var lease *accountstate.Lease
	if eligible {
		lease, err = accountstate.AcquirePassword(ctx, s.pool, principal.UserID)
	} else {
		lease, err = accountstate.AcquireSignIn(ctx, s.pool, identifier)
	}
	if err != nil {
		return WebSession{}, err
	}
	defer lease.Close()
	transact := leaseTransactor(lease)
	browser := browserDigest(attempt.KnownBrowser)
	var blocked, known bool
	var lockedUntil time.Time
	if err := lease.Transact(ctx, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		if lockedUntil, err = accountstate.LockedUntil(txCtx, tx, identifier); err != nil || !eligible {
			return err
		}
		if err := tx.QueryRow(txCtx, `SELECT EXISTS(SELECT 1 FROM person_password_operations
			WHERE user_id=$1 AND state='claimed')`, principal.UserID).Scan(&blocked); err != nil {
			return err
		}
		if browser != nil {
			known, err = accountstate.KnownBrowser(txCtx, tx, browser, principal.UserID)
		}
		return err
	}); err != nil {
		return WebSession{}, err
	}
	if blocked {
		return s.failedSignInOn(ctx, transact, credentialLDAP, identifier)
	}
	// A locked name still takes a password from a browser the person has
	// signed in with before: others' guessing locks the name, and must not
	// keep the person out.
	if !lockedUntil.IsZero() && !known {
		log.Printf("LDAP sign-in for %s refused: the username is locked after wrong passwords", who)
		return s.lockedOut(ctx, transact, credentialLDAP, identifier, lockedUntil)
	}

	// Perform the directory work even for an ineligible or unknown Grant user.
	// That keeps account discovery from becoming a useful timing signal.
	verifyCtx, cancelVerify := context.WithTimeout(ctx, accountstate.DirectoryCheckBudget)
	protocolErr := s.ldapPassword.VerifyPassword(verifyCtx, username, attempt.Password)
	unreachable := errors.Is(protocolErr, accountstate.ErrDirectoryUnavailable) || verifyCtx.Err() != nil
	cancelVerify()
	if unreachable {
		log.Printf("LDAP sign-in unavailable: %v", protocolErr)
		return WebSession{}, errSignInUnavailable
	}
	if protocolErr != nil {
		log.Printf("LDAP sign-in for %s failed: %v", who, protocolErr)
	}
	if !eligible {
		reason := "it is not a Grant user"
		switch {
		case !found:
		case status != "active":
			reason = "the Grant user is not active"
		case kind != UserKindPerson:
			reason = "the Grant user is not a person"
		case principal.Username == BreakGlassUsername:
			reason = "administrator must use the built-in password"
		}
		log.Printf("LDAP sign-in for %s refused: %s", who, reason)
	}
	if !eligible || protocolErr != nil {
		return s.wrongPassword(ctx, transact, credentialLDAP, identifier, browser, known, principal.UserID)
	}
	return s.finishPasswordSignIn(ctx, transact, principal, credentialLDAP, attempt, snapshot)
}

// finishPasswordSignIn makes the session for a right password, or marks the
// session that asked as confirmed.
func (s *Service) finishPasswordSignIn(ctx context.Context, transact transactor, principal Principal, credentialType string,
	attempt PasswordAttempt, expected ...accountstate.State) (WebSession, error) {
	if attempt.confirm == "" {
		return s.createWebSessionOn(ctx, transact, principal, credentialType, attempt.KnownBrowser, expected...)
	}
	return WebSession{Confirmation: true}, transact(ctx, func(tx pgx.Tx) error {
		return s.confirmSession(ctx, tx, attempt.confirm, principal.UserID, credentialType, time.Now())
	})
}

// addressAttempts is how many password attempts one visitor address may
// make on management's forms in addressWindow, across every username, so
// one address can't try a password against many names. It is a separate
// count from any name's lock, which only holds back the one name.
const (
	addressAttempts = 20
	addressWindow   = 15 * time.Minute
)

// admitAddress counts an attempt from address before its password is
// looked at, so a burst can't get past the limit, and refuses one over it.
// An unknown address isn't counted.
func (s *Service) admitAddress(ctx context.Context, address string) error {
	if address == "" {
		return nil
	}
	var attempts int
	var until time.Time
	err := s.pool.QueryRow(ctx, `INSERT INTO login_throttles AS throttle(identifier_hash,failed_attempts,last_failed_at)
		VALUES($1,1,clock_timestamp())
		ON CONFLICT (identifier_hash) DO UPDATE SET
		failed_attempts=CASE WHEN throttle.last_failed_at<=clock_timestamp()-make_interval(secs=>$2)
			THEN 1 ELSE LEAST(throttle.failed_attempts+1,$3+1) END,
		last_failed_at=CASE WHEN throttle.last_failed_at<=clock_timestamp()-make_interval(secs=>$2)
			THEN clock_timestamp() ELSE throttle.last_failed_at END
		RETURNING failed_attempts,last_failed_at+make_interval(secs=>$2)`, loginIdentifierDigest("management-address\x00"+addressKey(address)), addressWindow.Seconds(), addressAttempts).Scan(&attempts, &until)
	if err != nil {
		return err
	}
	if attempts > addressAttempts {
		log.Printf("management sign-in refused: %d attempts from %s in %s", addressAttempts, addressKey(address), addressWindow)
		return &AppError{Kind: KindRateLimited, Message: "Too many sign-in attempts came from your network. Try again at " + clock.Clock(until) + "."}
	}
	return nil
}

// lockedOut records an attempt at a locked name and says when it unlocks.
// Unknown names lock the same way, so this says nothing about whether the
// name exists.
func (s *Service) lockedOut(ctx context.Context, transact transactor, credentialType string, identifier []byte, until time.Time) (WebSession, error) {
	if _, err := s.failedSignInOn(ctx, transact, credentialType, identifier); !IsKind(err, KindUnauthorized) {
		return WebSession{}, err
	}
	return WebSession{}, &AppError{Kind: KindRateLimited, Field: "username", Message: "Too many wrong passwords were tried for this username. Try again at " +
		clock.Clock(until) + ", or from a browser you have signed in with before."}
}

// browserDigest is the hash of a known-browser token, or nil for one that
// can't be a token Grant gave.
func browserDigest(token string) []byte {
	if len(token) != 43 || strings.Trim(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return nil
	}
	return secretDigest(token)
}

// wrongPassword counts a wrong password, against a known browser it came
// from or else against the name, and records it, on the lease's connection
// before the lease is released, so the next attempt at the name sees it.
func (s *Service) wrongPassword(ctx context.Context, transact transactor, credentialType string, identifier, browser []byte, known bool, userID string) (WebSession, error) {
	err := transact(ctx, func(tx pgx.Tx) error {
		if known {
			return accountstate.FailedKnownBrowser(ctx, tx, browser, userID)
		}
		return accountstate.CountFailure(ctx, tx, identifier)
	})
	if err != nil {
		return WebSession{}, err
	}
	return s.failedSignInOn(ctx, transact, credentialType, identifier)
}

func (s *Service) failedPasswordSignIn(ctx context.Context, credentialType, username string, count bool) (WebSession, error) {
	return s.failedSignIn(ctx, credentialType, loginIdentifierDigest(strings.TrimSpace(username)), count)
}

func (s *Service) loginLocked(ctx context.Context, identifier []byte) (bool, error) {
	var locked bool
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(locked_until>transaction_timestamp(),false)
		FROM login_throttles WHERE identifier_hash=$1`, identifier).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return locked, err
}

func loginFailureEvent(credentialType string) string {
	switch credentialType {
	case credentialLDAP:
		return "ldap_login.failed"
	case credentialOIDC:
		return "oidc_login.failed"
	default:
		return "builtin_login.failed"
	}
}

func (s *Service) failedSignIn(ctx context.Context, credentialType string, identifier []byte, countAttempt bool) (WebSession, error) {
	ctx = change.WithCredential(ctx, credentialType, "")
	if err := s.recordLoginFailure(ctx, s.transact, credentialType, identifier, countAttempt); err != nil {
		return WebSession{}, err
	}
	return WebSession{}, &AppError{Kind: KindUnauthorized, Message: "wrong username or password"}
}

// failedSignInOn records a failed attempt that is counted already, or not
// at all, with transact.
func (s *Service) failedSignInOn(ctx context.Context, transact transactor, credentialType string, identifier []byte) (WebSession, error) {
	ctx = change.WithCredential(ctx, credentialType, "")
	if err := s.recordLoginFailure(ctx, transact, credentialType, identifier, false); err != nil {
		return WebSession{}, err
	}
	return WebSession{}, &AppError{Kind: KindUnauthorized, Message: "wrong username or password"}
}

func (s *Service) recordLoginFailure(ctx context.Context, transact transactor, credentialType string, identifier []byte, countAttempt bool) error {
	return transact(ctx, func(tx pgx.Tx) error {
		if countAttempt {
			if err := accountstate.CountFailure(ctx, tx, identifier); err != nil {
				return err
			}
		}
		return s.recordGeneric(ctx, tx, loginFailureEvent(credentialType), withVisitor(ctx, map[string]string{
			"identifier_hash": fmt.Sprintf("%x", identifier),
		}))
	})
}

// createWebSessionOn makes the session for a password sign-in and
// remembers the browser it came from: its token when it had a valid one, so
// one browser keeps one token, or a new one, returned for its cookie. The
// name's failures stay counted: a sign-in proves the person knows the
// password, not that nobody else is guessing at it.
func (s *Service) createWebSessionOn(ctx context.Context, transact transactor, principal Principal, credentialType, knownBrowser string, expected ...accountstate.State) (WebSession, error) {
	token, err := generateSessionToken()
	if err != nil {
		return WebSession{}, err
	}
	if browserDigest(knownBrowser) == nil {
		if knownBrowser, err = randomURLSecret(); err != nil {
			return WebSession{}, err
		}
	}
	out := WebSession{Token: token, Principal: principal, KnownBrowser: knownBrowser}
	actorCtx := change.WithActor(change.WithCredential(ctx, credentialType, ""), principal.UserID)
	err = transact(actorCtx, func(tx pgx.Tx) error {
		if err := s.insertWebSession(actorCtx, tx, &out, credentialType, time.Now(), expected...); err != nil {
			return err
		}
		return accountstate.RememberBrowser(actorCtx, tx, secretDigest(knownBrowser), principal.UserID)
	})
	return out, err
}

// insertWebSession makes a session; confirmedAt is when the person proved it
// was them, zero if that isn't known.
func (s *Service) insertWebSession(ctx context.Context, tx pgx.Tx, out *WebSession, credentialType string, confirmedAt time.Time, expected ...accountstate.State) error {
	var status, kind string
	var protected bool
	if err := tx.QueryRow(ctx, `SELECT status,kind,is_break_glass FROM users WHERE id=$1 FOR UPDATE`, out.Principal.UserID).Scan(&status, &kind, &protected); err != nil {
		return err
	}
	if status != "active" || (credentialType != credentialBuiltin && (kind != UserKindPerson || protected)) {
		return &AppError{Kind: KindUnauthorized, Message: "sign-in authority changed; sign in again"}
	}
	state, err := accountstate.Read(ctx, tx, out.Principal.UserID, false)
	if err != nil {
		return err
	}
	if credentialType != credentialBuiltin && state.SignInRevision != s.signInRevision {
		return &AppError{Kind: KindUnauthorized, Message: "sign-in configuration changed; sign in again"}
	}
	if len(expected) > 0 && (expected[0].CredentialVersion != state.CredentialVersion ||
		expected[0].LifecycleVersion != state.LifecycleVersion || expected[0].SignInRevision != state.SignInRevision) {
		return &AppError{Kind: KindUnauthorized, Message: "sign-in authority changed; sign in again"}
	}
	err = tx.QueryRow(ctx, `INSERT INTO web_sessions(user_id,token_hash,idle_expires_at,absolute_expires_at,credential_type,
		credential_version,lifecycle_version,authentication_version,sign_in_revision,confirmed_at)
		VALUES($1,$2,transaction_timestamp()+$3*interval '1 second',transaction_timestamp()+$4*interval '1 second',$5,$6,$7,$8,$9,
		CASE WHEN $10 THEN LEAST($11::timestamptz,transaction_timestamp()) END)
		RETURNING created_at,idle_expires_at,absolute_expires_at`, out.Principal.UserID, sessionDigest(out.Token),
		int64(accountstate.SessionIdle/time.Second), int64(accountstate.SessionAbsolute/time.Second), credentialType,
		state.CredentialVersion, state.LifecycleVersion, state.AuthenticationVersion, state.SignInRevision, !confirmedAt.IsZero(), confirmedAt).
		Scan(&out.CreatedAt, &out.IdleExpiresAt, &out.AbsoluteExpiresAt)
	if err != nil {
		return databaseError(err, "web session")
	}
	return s.recordGeneric(ctx, tx, "web_session.created", withVisitor(ctx, map[string]string{"user_id": out.Principal.UserID}))
}

type visitorKey struct{}

// WithVisitor carries the visitor's address, read behind trusted proxies, to
// the sign-in events recorded with ctx, which history keeps for a set time.
func WithVisitor(ctx context.Context, address string) context.Context {
	if address == "" {
		return ctx
	}
	return context.WithValue(ctx, visitorKey{}, address)
}

// withVisitor adds the visitor's address to a sign-in event's data.
func withVisitor(ctx context.Context, data map[string]string) map[string]string {
	if address, _ := ctx.Value(visitorKey{}).(string); address != "" {
		data["client_ip"] = address
	}
	return data
}

func randomURLSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func secretDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func (s *Service) BeginOIDCSignIn(ctx context.Context, next string) (OIDCSignIn, error) {
	return s.beginOIDC(ctx, next, "")
}

// BeginOIDCConfirm sends the person at a Management session to the provider,
// to sign in again unless they did within ConfirmedFor, which confirms the
// session from that sign-in on.
func (s *Service) BeginOIDCConfirm(ctx context.Context, next string) (OIDCSignIn, error) {
	kind, session := change.Credential(ctx)
	if kind != credentialWebSession || session == "" {
		return OIDCSignIn{}, &AppError{Kind: KindUnauthorized, Message: "sign in first"}
	}
	return s.beginOIDC(ctx, next, session)
}

// beginOIDC starts a sign-in, or the confirmation of the session confirm.
func (s *Service) beginOIDC(ctx context.Context, next, confirm string) (OIDCSignIn, error) {
	if s.signInMethod != SignInOIDC || s.oidcIdentity == nil {
		return OIDCSignIn{}, &AppError{Kind: KindNotFound, Message: "single sign-on is not configured"}
	}
	state, err := randomURLSecret()
	if err != nil {
		return OIDCSignIn{}, fmt.Errorf("generate OIDC state: %w", err)
	}
	nonce, err := randomURLSecret()
	if err != nil {
		return OIDCSignIn{}, fmt.Errorf("generate OIDC nonce: %w", err)
	}
	verifier, err := randomURLSecret()
	if err != nil {
		return OIDCSignIn{}, fmt.Errorf("generate PKCE verifier: %w", err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(secretDigest(verifier))
	authorizationURL, err := s.oidcIdentity.AuthorizationURL(state, nonce, challenge, oidcMaxAge(confirm))
	if err != nil {
		log.Printf("OIDC sign-in unavailable: %v", err)
		return OIDCSignIn{}, &AppError{Kind: KindUnavailable, Message: "Single sign-on isn't available right now. Try again later."}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM oidc_sign_in_attempts WHERE expires_at<=transaction_timestamp()`); err != nil {
		return OIDCSignIn{}, err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO oidc_sign_in_attempts(state_hash,nonce,pkce_verifier,next_path,expires_at,sign_in_revision,oidc_attempt_version,
		confirm_session_id)
		SELECT $1,$2,$3,$4,transaction_timestamp()+$5*interval '1 second',revision,oidc_attempt_version,NULLIF($7,'')::uuid
		FROM account_sign_in_state WHERE revision=$6 AND method='oidc'`,
		secretDigest(state), nonce, verifier, next, int64(oidcAttemptLifetime/time.Second), s.signInRevision, confirm)
	if err != nil {
		return OIDCSignIn{}, err
	}
	if tag.RowsAffected() != 1 {
		return OIDCSignIn{}, &AppError{Kind: KindUnauthorized, Message: "sign-in configuration changed"}
	}
	return OIDCSignIn{URL: authorizationURL, State: state}, nil
}

// oidcMaxAge is how long ago the person may have signed in at the provider: a
// sign-in takes any, the confirmation of the session confirm a recent one.
func oidcMaxAge(confirm string) time.Duration {
	if confirm == "" {
		return 0
	}
	return ConfirmedFor
}

func (s *Service) CompleteOIDCSignIn(ctx context.Context, state, code string) (WebSession, string, error) {
	if s.signInMethod != SignInOIDC || s.oidcIdentity == nil {
		return WebSession{}, "", &AppError{Kind: KindNotFound, Message: "single sign-on is not configured"}
	}
	var nonce, verifier, next, confirm string
	var attemptRevision, attemptVersion int64
	var startedAt time.Time
	err := s.pool.QueryRow(ctx, `DELETE FROM oidc_sign_in_attempts
		WHERE state_hash=$1 AND expires_at>transaction_timestamp()
		RETURNING nonce,pkce_verifier,next_path,sign_in_revision,oidc_attempt_version,created_at,COALESCE(confirm_session_id::text,'')`,
		secretDigest(state)).Scan(&nonce, &verifier, &next, &attemptRevision, &attemptVersion, &startedAt, &confirm)
	if errors.Is(err, pgx.ErrNoRows) {
		_, failureErr := s.failedSignIn(ctx, credentialOIDC, loginIdentifierDigest(""), false)
		if !IsKind(failureErr, KindUnauthorized) {
			return WebSession{}, "", failureErr
		}
		return WebSession{}, "", &AppError{Kind: KindUnauthorized, Message: "single sign-on could not be completed"}
	}
	if err != nil {
		return WebSession{}, "", err
	}
	identity, err := s.oidcIdentity.ExchangeAndVerify(ctx, code, verifier, nonce, startedAt, oidcMaxAge(confirm))
	if err != nil {
		log.Printf("OIDC sign-in failed during token verification: %v", err)
		_, failureErr := s.failedSignIn(ctx, credentialOIDC, loginIdentifierDigest(""), false)
		if !IsKind(failureErr, KindUnauthorized) {
			return WebSession{}, "", failureErr
		}
		return WebSession{}, "", &AppError{Kind: KindUnauthorized, Message: "single sign-on could not be completed"}
	}
	if identity.Issuer == "" || identity.Subject == "" || strings.TrimSpace(identity.Username) == "" {
		log.Printf("OIDC sign-in failed: verified identity is missing issuer, subject, or username")
		_, failureErr := s.failedSignIn(ctx, credentialOIDC, loginIdentifierDigest(""), false)
		if !IsKind(failureErr, KindUnauthorized) {
			return WebSession{}, "", failureErr
		}
		return WebSession{}, "", &AppError{Kind: KindUnauthorized, Message: "single sign-on could not be completed"}
	}

	identity.Username = strings.TrimSpace(identity.Username)
	identifier := loginIdentifierDigest(identity.Username)
	locked, err := s.loginLocked(ctx, identifier)
	if err != nil {
		return WebSession{}, "", err
	}
	if locked {
		_, err := s.failedSignIn(ctx, credentialOIDC, identifier, false)
		return WebSession{}, "", err
	}
	if confirm != "" {
		confirmed := false
		err := s.transact(ctx, func(tx pgx.Tx) error {
			var userID string
			err := tx.QueryRow(ctx, `SELECT u.id::text FROM web_sessions session JOIN users u ON u.id=session.user_id
				WHERE session.id=$1 AND session.revoked_at IS NULL AND session.credential_type=$2
				AND u.oidc_issuer=$3 AND u.oidc_subject=$4`, confirm, credentialOIDC, identity.Issuer, identity.Subject).Scan(&userID)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && identity.SignedInAt.IsZero() {
				return nil
			}
			if err != nil {
				return err
			}
			confirmed = true
			return s.confirmSession(change.WithActor(ctx, userID), tx, confirm, userID, credentialOIDC, identity.SignedInAt)
		})
		if err != nil {
			return WebSession{}, "", err
		}
		if !confirmed {
			_, err := s.failedSignIn(ctx, credentialOIDC, identifier, true)
			if !IsKind(err, KindUnauthorized) {
				return WebSession{}, "", err
			}
			return WebSession{}, "", &AppError{Kind: KindUnauthorized, Message: "single sign-on could not confirm it's you"}
		}
		return WebSession{Confirmation: true}, next, nil
	}

	token, err := generateSessionToken()
	if err != nil {
		return WebSession{}, "", err
	}
	var out WebSession
	var refused bool
	actorCtx := change.WithCredential(ctx, credentialOIDC, "")
	err = s.transact(actorCtx, func(tx pgx.Tx) error {
		var current bool
		if err := tx.QueryRow(actorCtx, `SELECT revision=$1 AND oidc_attempt_version=$2 AND method='oidc'
			FROM account_sign_in_state`, attemptRevision, attemptVersion).Scan(&current); err != nil {
			return err
		}
		if !current {
			refused = true
			return nil
		}
		var principal Principal
		var status, kind, storedIssuer, storedSubject string
		lookupErr := tx.QueryRow(actorCtx, `SELECT id::text,username,status,kind,
			COALESCE(oidc_issuer,''),COALESCE(oidc_subject,'')
			FROM users WHERE oidc_issuer=$1 AND oidc_subject=$2 FOR UPDATE`, identity.Issuer, identity.Subject).
			Scan(&principal.UserID, &principal.Username, &status, &kind, &storedIssuer, &storedSubject)
		if errors.Is(lookupErr, pgx.ErrNoRows) {
			lookupErr = tx.QueryRow(actorCtx, `SELECT id::text,username,status,kind,
				COALESCE(oidc_issuer,''),COALESCE(oidc_subject,'')
				FROM users WHERE username=$1 FOR UPDATE`, identity.Username).
				Scan(&principal.UserID, &principal.Username, &status, &kind, &storedIssuer, &storedSubject)
		}
		if errors.Is(lookupErr, pgx.ErrNoRows) {
			refused = true
			return nil
		}
		if lookupErr != nil {
			return lookupErr
		}
		actorCtx = change.WithActor(actorCtx, principal.UserID)
		// Recheck after the user lock: an invalidation may have committed
		// while subject lookup was waiting for the row.
		if err := tx.QueryRow(actorCtx, `SELECT revision=$1 AND oidc_attempt_version=$2 FROM account_sign_in_state`, attemptRevision, attemptVersion).Scan(&current); err != nil {
			return err
		}
		if !current {
			refused = true
			return nil
		}
		// The provider identifies the person only after code exchange. Check
		// their cutoff under the user lock, including changes during exchange.
		if err := tx.QueryRow(actorCtx, `SELECT $2::timestamptz > oidc_sign_in_after
			FROM account_security_state WHERE user_id=$1`, principal.UserID, startedAt).Scan(&current); err != nil {
			return err
		}
		if !current {
			refused = true
			return nil
		}
		if status != "active" || kind != UserKindPerson || principal.Username == BreakGlassUsername {
			refused = true
			return nil
		}
		if storedIssuer == "" {
			if allowed, err := accountstate.MayLinkOIDC(actorCtx, tx, principal.UserID); err != nil {
				return err
			} else if !allowed {
				log.Printf("management: single sign-on didn't link to %s, who administers something; a root owner allows that with grant credentials allow-oidc-link", principal.Username)
				refused = true
				return nil
			}
			if _, err := tx.Exec(actorCtx, `UPDATE users SET oidc_issuer=$1,oidc_subject=$2,updated_at=transaction_timestamp()
				WHERE id=$3`, identity.Issuer, identity.Subject, principal.UserID); err != nil {
				refused = true
				return nil
			}
			if err := s.recordGeneric(actorCtx, tx, "oidc_identity.linked", map[string]string{"user_id": principal.UserID}); err != nil {
				return err
			}
			if s.accessNotices != nil {
				if _, err := s.accessNotices.QueueOIDCLinkedNotice(actorCtx, tx, principal.UserID); err != nil {
					return err
				}
			}
		} else if storedIssuer != identity.Issuer || storedSubject != identity.Subject {
			refused = true
			return s.recordGeneric(actorCtx, tx, "oidc_identity.mismatch", map[string]string{
				"user_id": principal.UserID, "subject_hash": fmt.Sprintf("%x", secretDigest(identity.Subject)),
			})
		}
		if _, err := tx.Exec(actorCtx, `DELETE FROM login_throttles WHERE identifier_hash=$1`, identifier); err != nil {
			return err
		}
		out = WebSession{Token: token, Principal: principal}
		return s.insertWebSession(actorCtx, tx, &out, credentialOIDC, identity.SignedInAt)
	})
	if err != nil {
		return WebSession{}, "", err
	}
	if refused {
		_, err := s.failedSignIn(ctx, credentialOIDC, identifier, true)
		if !IsKind(err, KindUnauthorized) {
			return WebSession{}, "", err
		}
		return WebSession{}, "", &AppError{Kind: KindUnauthorized, Message: "single sign-on could not be completed"}
	}
	return out, next, nil
}

// RejectOIDCSignIn consumes an attempt when the provider redirects back with
// an OAuth error. The provider's error text is deliberately not accepted or
// recorded because it could contain credential material.
func (s *Service) RejectOIDCSignIn(ctx context.Context, state string) error {
	if s.signInMethod != SignInOIDC {
		return &AppError{Kind: KindNotFound, Message: "single sign-on is not configured"}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM oidc_sign_in_attempts WHERE state_hash=$1`, secretDigest(state)); err != nil {
		return err
	}
	ctx = change.WithCredential(ctx, credentialOIDC, "")
	return s.recordLoginFailure(ctx, s.transact, credentialOIDC, loginIdentifierDigest(""), false)
}

// AllowOIDCLink lets the next first single sign-on as username, within
// accountstate.OIDCLinkAllowance, link to them although they administer
// something. Only root owners may, on the person's page or the command line.
func (s *Service) AllowOIDCLink(ctx context.Context, username string) (time.Time, error) {
	if err := validateMachineName("username", username); err != nil {
		return time.Time{}, err
	}
	var until time.Time
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		var userID, kind, status string
		var breakGlass, linked bool
		if err := tx.QueryRow(ctx, `SELECT id::text,kind,status,is_break_glass,oidc_issuer IS NOT NULL FROM users WHERE username=$1 FOR UPDATE`, username).
			Scan(&userID, &kind, &status, &breakGlass, &linked); err != nil {
			return scanNotFound(err, "user")
		}
		switch {
		case kind != UserKindPerson || breakGlass || status != "active":
			return &AppError{Kind: KindConflict, Message: "only an active person signs in with single sign-on"}
		case linked:
			return &AppError{Kind: KindConflict, Message: username + " is already linked; unlink it first"}
		}
		if err := tx.QueryRow(ctx, `UPDATE users SET oidc_link_allowed_until=clock_timestamp()+make_interval(secs=>$2) WHERE id=$1
			RETURNING oidc_link_allowed_until`, userID, accountstate.OIDCLinkAllowance.Seconds()).Scan(&until); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "oidc_identity.link_allowed", map[string]string{"user_id": userID})
	})
	return until, err
}

// WithdrawOIDCLink takes back a root owner's allowance for a first single
// sign-on to link to username, if it hasn't been used.
func (s *Service) WithdrawOIDCLink(ctx context.Context, username string) error {
	if err := validateMachineName("username", username); err != nil {
		return err
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); err != nil {
			return err
		}
		var userID string
		err := tx.QueryRow(ctx, `UPDATE users SET oidc_link_allowed_until=NULL WHERE username=$1 AND oidc_link_allowed_until>clock_timestamp()
			RETURNING id::text`, username).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "oidc_identity.link_withdrawn", map[string]string{"user_id": userID})
	})
}

// UnlinkOIDC removes a provider identity so the next successful sign-in can
// establish a new issuer/subject link. Existing OIDC sessions are revoked.
// Only root owners may, on the person's page or the command line.
func (s *Service) UnlinkOIDC(ctx context.Context, username string) error {
	if err := validateMachineName("username", username); err != nil {
		return err
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		var userID string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1`, username).Scan(&userID); err != nil {
			return scanNotFound(err, "user")
		}
		if err := accountstate.LockUsers(ctx, tx, userID); err != nil {
			return err
		}
		var linked bool
		err := tx.QueryRow(ctx, `SELECT id::text,oidc_issuer IS NOT NULL OR EXISTS(SELECT 1 FROM account_oidc_links WHERE user_id=users.id) FROM users WHERE username=$1 FOR UPDATE`, username).
			Scan(&userID, &linked)
		if err != nil {
			return scanNotFound(err, "user")
		}
		if !linked {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM account_oidc_links WHERE user_id=$1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET oidc_issuer=NULL,oidc_subject=NULL,updated_at=transaction_timestamp() WHERE id=$1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at=transaction_timestamp()
			WHERE user_id=$1 AND credential_type=$2 AND revoked_at IS NULL`, userID, credentialOIDC); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "oidc_identity.unlinked", map[string]string{"user_id": userID})
	})
}
