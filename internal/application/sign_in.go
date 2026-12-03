package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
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
}

// OIDCIdentityProvider performs discovery, authorization URL construction,
// code exchange, and ID-token verification. It never decides what a Grant
// user may do.
type OIDCIdentityProvider interface {
	// AuthorizationURL fails while the provider hasn't been reached.
	AuthorizationURL(state, nonce, codeChallenge string) (string, error)
	// ExchangeAndVerify redeems a code for the attempt begun at the time given.
	ExchangeAndVerify(ctx context.Context, code, verifier, nonce string, startedAt time.Time) (OIDCIdentity, error)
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

// LoginPassword is the normal password-form boundary. It is LDAP-only and
// deliberately refuses the recovery administrator, whose password is
// accepted only by LoginBreakGlass and /login/break-glass.
func (s *Service) LoginPassword(ctx context.Context, username, password string) (WebSession, error) {
	// Usernames are lowercase, so "Alice" signs in as alice.
	username = strings.ToLower(strings.TrimSpace(username))
	// Neither refusal looks at a password, so neither counts as an attempt:
	// otherwise this form could lock the recovery account without one guess.
	if username == BreakGlassUsername {
		return s.failedPasswordSignIn(ctx, credentialBuiltin, username, false)
	}
	if s.signInMethod != SignInLDAP {
		return s.failedPasswordSignIn(ctx, credentialBuiltin, username, false)
	}
	return s.LoginLDAP(ctx, username, password)
}

// LoginBreakGlass deliberately accepts only the reserved administrator.
func (s *Service) LoginBreakGlass(ctx context.Context, username, password string) (WebSession, error) {
	return s.LoginBuiltin(ctx, username, password)
}

// LoginBreakGlassFrom is LoginBreakGlass for a visitor at address. Attempts
// are then counted for that address alone, so wrong guesses from elsewhere
// cannot keep the administrator out of the recovery form.
func (s *Service) LoginBreakGlassFrom(ctx context.Context, address, username, password string) (WebSession, error) {
	return s.loginBuiltin(ctx, address, username, password)
}

// ldapSignInBudget bounds the directory's part of a sign-in. The person's
// password lease holds a pooled database connection meanwhile, so a slow
// directory must not hold it for long.
const ldapSignInBudget = 5 * time.Second

// transactor runs a transaction: on the pool, or on a connection a sign-in
// already holds.
type transactor func(context.Context, func(pgx.Tx) error) error

func (s *Service) LoginLDAP(ctx context.Context, username, password string) (WebSession, error) {
	username = strings.TrimSpace(username)
	identifier := loginIdentifierDigest(username)
	if s.signInMethod != SignInLDAP || s.ldapPassword == nil {
		log.Printf("LDAP sign-in for %q refused: LDAP sign-in is not configured", username)
		return s.failedSignIn(ctx, credentialLDAP, identifier, false)
	}
	// Empty passwords never cross the protocol boundary. LDAP calls these
	// unauthenticated binds and some servers answer them successfully.
	if password == "" {
		log.Printf("LDAP sign-in for %q refused: password is empty", username)
		return s.failedSignIn(ctx, credentialLDAP, identifier, false)
	}
	admitted, err := s.admitSignInAttempt(ctx, identifier)
	if err != nil {
		return WebSession{}, err
	}
	if !admitted {
		log.Printf("LDAP sign-in for %q refused: login identifier is locked", username)
		return s.failedSignIn(ctx, credentialLDAP, identifier, false)
	}

	var principal Principal
	var status, kind string
	var snapshot accountstate.State
	err = s.pool.QueryRow(ctx, `SELECT u.id::text,username,status,kind,security.credential_version,
		security.lifecycle_version,configuration.revision FROM users u
		JOIN account_security_state security ON security.user_id=u.id CROSS JOIN account_sign_in_state configuration
		WHERE username=$1`, username).
		Scan(&principal.UserID, &principal.Username, &status, &kind, &snapshot.CredentialVersion, &snapshot.LifecycleVersion, &snapshot.SignInRevision)
	eligible := err == nil && status == "active" && kind == UserKindPerson && principal.Username != BreakGlassUsername
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return WebSession{}, err
	}
	// Hold the writer's exclusion across verification and session issuance.
	// Otherwise an old-password bind during a claimed LDAP write could create
	// a new session carrying the already-incremented credential version.
	var transact transactor = s.transact
	if eligible {
		lease, lockErr := accountstate.AcquirePassword(ctx, s.pool, principal.UserID)
		if lockErr != nil {
			return WebSession{}, lockErr
		}
		defer lease.Close()
		// The lease keeps one pooled connection until this sign-in is over,
		// so the rest of it runs on that connection. Taking a second one
		// while holding the first let a pool's worth of simultaneous
		// sign-ins wait for each other forever.
		transact = func(ctx context.Context, fn func(pgx.Tx) error) error {
			return lease.Transact(ctx, func(_ context.Context, tx pgx.Tx) error { return fn(tx) })
		}
		var blocked bool
		if err := lease.Transact(ctx, func(txCtx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(txCtx, `SELECT EXISTS(SELECT 1 FROM person_password_operations
				WHERE user_id=$1 AND state='claimed')`, principal.UserID).Scan(&blocked)
		}); err != nil {
			return WebSession{}, err
		}
		if blocked {
			return s.failedSignInOn(ctx, transact, credentialLDAP, identifier)
		}
	}

	// Perform the directory work even for an ineligible or unknown Grant user.
	// That keeps account discovery from becoming a useful timing signal.
	verifyCtx, cancelVerify := context.WithTimeout(ctx, ldapSignInBudget)
	protocolErr := s.ldapPassword.VerifyPassword(verifyCtx, username, password)
	cancelVerify()
	if protocolErr != nil {
		log.Printf("LDAP sign-in for %q failed: %v", username, protocolErr)
	}
	if !eligible {
		reason := "Grant user does not exist"
		if err == nil {
			switch {
			case status != "active":
				reason = "Grant user is not active"
			case kind != UserKindPerson:
				reason = "Grant user is not a person"
			case principal.Username == BreakGlassUsername:
				reason = "administrator must use the built-in password"
			}
		}
		log.Printf("LDAP sign-in for %q refused: %s", username, reason)
	}
	if !eligible || protocolErr != nil {
		return s.failedSignInOn(ctx, transact, credentialLDAP, identifier)
	}
	return s.createWebSessionOn(ctx, transact, principal, credentialLDAP, identifier, snapshot)
}

// admitSignInAttempt counts one password attempt for identifier before the
// password is looked at, and reports whether the attempt may go on. Five
// attempts within 15 minutes lock the identifier for a minute, and every
// further attempt locks it again; nothing is counted while it is locked. A
// successful sign-in clears the count.
//
// Counting first, in one statement, makes the limit hold for attempts sent at
// the same moment. Checking the lock, verifying, and counting afterwards let
// all of them through.
func (s *Service) admitSignInAttempt(ctx context.Context, identifier []byte) (bool, error) {
	var attempts int
	err := s.pool.QueryRow(ctx, `INSERT INTO login_throttles AS throttle(identifier_hash,failed_attempts,last_failed_at)
		VALUES($1,1,clock_timestamp())
		ON CONFLICT (identifier_hash) DO UPDATE SET
		failed_attempts=CASE WHEN throttle.last_failed_at<clock_timestamp()-interval '15 minutes'
			THEN 1 ELSE throttle.failed_attempts+1 END,
		last_failed_at=clock_timestamp(),
		locked_until=CASE WHEN
			(CASE WHEN throttle.last_failed_at<clock_timestamp()-interval '15 minutes'
			 THEN 1 ELSE throttle.failed_attempts+1 END)>=5
			THEN clock_timestamp()+interval '1 minute' ELSE NULL END
		WHERE throttle.locked_until IS NULL OR throttle.locked_until<=clock_timestamp()
		RETURNING failed_attempts`, identifier).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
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

// failedSignInOn records a failed password attempt that admitSignInAttempt
// has already counted, with transact.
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
			_, err := tx.Exec(ctx, `INSERT INTO login_throttles(identifier_hash,failed_attempts,last_failed_at)
				VALUES($1,1,transaction_timestamp())
				ON CONFLICT (identifier_hash) DO UPDATE SET
				failed_attempts=CASE WHEN login_throttles.last_failed_at<transaction_timestamp()-interval '15 minutes'
					THEN 1 ELSE login_throttles.failed_attempts+1 END,
				last_failed_at=transaction_timestamp(),
				locked_until=CASE WHEN
					(CASE WHEN login_throttles.last_failed_at<transaction_timestamp()-interval '15 minutes'
					 THEN 1 ELSE login_throttles.failed_attempts+1 END)>=5
					THEN transaction_timestamp()+interval '1 minute' ELSE NULL END`, identifier)
			if err != nil {
				return err
			}
		}
		return s.recordGeneric(ctx, tx, loginFailureEvent(credentialType), map[string]string{
			"identifier_hash": fmt.Sprintf("%x", identifier),
		})
	})
}

func (s *Service) createWebSession(ctx context.Context, principal Principal, credentialType string, identifier []byte, expected ...accountstate.State) (WebSession, error) {
	return s.createWebSessionOn(ctx, s.transact, principal, credentialType, identifier, expected...)
}

func (s *Service) createWebSessionOn(ctx context.Context, transact transactor, principal Principal, credentialType string, identifier []byte, expected ...accountstate.State) (WebSession, error) {
	token, err := generateSessionToken()
	if err != nil {
		return WebSession{}, err
	}
	out := WebSession{Token: token, Principal: principal}
	actorCtx := change.WithActor(change.WithCredential(ctx, credentialType, ""), principal.UserID)
	err = transact(actorCtx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(actorCtx, `DELETE FROM login_throttles WHERE identifier_hash=$1`, identifier); err != nil {
			return err
		}
		return s.insertWebSession(actorCtx, tx, &out, credentialType, expected...)
	})
	return out, err
}

func (s *Service) insertWebSession(ctx context.Context, tx pgx.Tx, out *WebSession, credentialType string, expected ...accountstate.State) error {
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
		credential_version,lifecycle_version,authentication_version,sign_in_revision)
		VALUES($1,$2,transaction_timestamp()+$3*interval '1 second',transaction_timestamp()+$4*interval '1 second',$5,$6,$7,$8,$9)
		RETURNING created_at,idle_expires_at,absolute_expires_at`, out.Principal.UserID, sessionDigest(out.Token),
		int64(sessionIdle/time.Second), int64(sessionAbsolute/time.Second), credentialType,
		state.CredentialVersion, state.LifecycleVersion, state.AuthenticationVersion, state.SignInRevision).
		Scan(&out.CreatedAt, &out.IdleExpiresAt, &out.AbsoluteExpiresAt)
	if err != nil {
		return databaseError(err, "web session")
	}
	return s.recordGeneric(ctx, tx, "web_session.created", map[string]string{"user_id": out.Principal.UserID})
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
	authorizationURL, err := s.oidcIdentity.AuthorizationURL(state, nonce, challenge)
	if err != nil {
		log.Printf("OIDC sign-in unavailable: %v", err)
		return OIDCSignIn{}, &AppError{Kind: KindUnavailable, Message: "Single sign-on isn't available right now. Try again later."}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM oidc_sign_in_attempts WHERE expires_at<=transaction_timestamp()`); err != nil {
		return OIDCSignIn{}, err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO oidc_sign_in_attempts(state_hash,nonce,pkce_verifier,next_path,expires_at,sign_in_revision,oidc_attempt_version)
		SELECT $1,$2,$3,$4,transaction_timestamp()+$5*interval '1 second',revision,oidc_attempt_version
		FROM account_sign_in_state WHERE revision=$6 AND method='oidc'`,
		secretDigest(state), nonce, verifier, next, int64(oidcAttemptLifetime/time.Second), s.signInRevision)
	if err != nil {
		return OIDCSignIn{}, err
	}
	if tag.RowsAffected() != 1 {
		return OIDCSignIn{}, &AppError{Kind: KindUnauthorized, Message: "sign-in configuration changed"}
	}
	return OIDCSignIn{URL: authorizationURL, State: state}, nil
}

func (s *Service) CompleteOIDCSignIn(ctx context.Context, state, code string) (WebSession, string, error) {
	if s.signInMethod != SignInOIDC || s.oidcIdentity == nil {
		return WebSession{}, "", &AppError{Kind: KindNotFound, Message: "single sign-on is not configured"}
	}
	var nonce, verifier, next string
	var attemptRevision, attemptVersion int64
	var startedAt time.Time
	err := s.pool.QueryRow(ctx, `DELETE FROM oidc_sign_in_attempts
		WHERE state_hash=$1 AND expires_at>transaction_timestamp()
		RETURNING nonce,pkce_verifier,next_path,sign_in_revision,oidc_attempt_version,created_at`, secretDigest(state)).Scan(&nonce, &verifier, &next, &attemptRevision, &attemptVersion, &startedAt)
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
	identity, err := s.oidcIdentity.ExchangeAndVerify(ctx, code, verifier, nonce, startedAt)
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
			if _, err := tx.Exec(actorCtx, `UPDATE users SET oidc_issuer=$1,oidc_subject=$2,updated_at=transaction_timestamp()
				WHERE id=$3`, identity.Issuer, identity.Subject, principal.UserID); err != nil {
				refused = true
				return nil
			}
			if err := s.recordGeneric(actorCtx, tx, "oidc_identity.linked", map[string]string{"user_id": principal.UserID}); err != nil {
				return err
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
		return s.insertWebSession(actorCtx, tx, &out, credentialOIDC)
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

// UnlinkOIDC removes a provider identity so the next successful sign-in can
// establish a new issuer/subject link. Existing OIDC sessions are revoked.
func (s *Service) UnlinkOIDC(ctx context.Context, username string) error {
	if err := validateMachineName("username", username); err != nil {
		return err
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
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
