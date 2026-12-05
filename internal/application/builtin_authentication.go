package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"grant/internal/accountstate"
	"grant/internal/personpassword"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

const (
	// management_ui.admin_password_min_length replaces this minimum. The
	// break-glass password is a single factor, for which NIST SP 800-63B
	// asks for 15 characters; 8, its minimum alongside a second factor, is
	// as low as it goes.
	DefaultBuiltinPasswordMinimumLength = 15
	LowestBuiltinPasswordMinimumLength  = 8
	MaximumBuiltinPasswordLength        = 128
	argonMemory                         = 19 * 1024
	argonIterations                     = 2
	argonParallelism                    = 1
	argonSaltLength                     = 16
	argonKeyLength                      = 32
	sessionPrefix                       = "grant_session_"
)

// BuiltinPasswordPolicy is selected by the deployment when a built-in
// credential is provisioned. The maximum remains an implementation safety
// limit because every accepted value is processed by the password hasher.
type BuiltinPasswordPolicy struct {
	minimumLength       int
	checkCommonPassword bool
}

func NewBuiltinPasswordPolicy(minimumLength int, checkCommonPassword bool) (BuiltinPasswordPolicy, error) {
	if minimumLength < LowestBuiltinPasswordMinimumLength || minimumLength > MaximumBuiltinPasswordLength {
		return BuiltinPasswordPolicy{}, fmt.Errorf("built-in password minimum length must be between %d and %d", LowestBuiltinPasswordMinimumLength, MaximumBuiltinPasswordLength)
	}
	return BuiltinPasswordPolicy{minimumLength: minimumLength, checkCommonPassword: checkCommonPassword}, nil
}

func DefaultBuiltinPasswordPolicy() BuiltinPasswordPolicy {
	return BuiltinPasswordPolicy{minimumLength: DefaultBuiltinPasswordMinimumLength, checkCommonPassword: true}
}

// blockedPasswords adds to the common passwords people's passwords are
// checked against (personpassword.Common) a few long ones that suit this
// account.
var blockedPasswords = map[string]struct{}{
	"123456789012345": {}, "administrator": {}, "correcthorsebatterystaple": {},
	"grantadministrator": {}, "letmeinletmein": {}, "passwordpassword": {},
	"qwertyqwertyqwerty": {}, "welcome123456789": {},
}

type WebSession struct {
	Token             string
	Principal         Principal
	CreatedAt         time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	// KnownBrowser is the token for the browser's known-browser cookie,
	// after a password sign-in.
	KnownBrowser string
	// Confirmation is set when the sign-in confirmed the session that asked
	// instead of making one: there is no token.
	Confirmation bool
}

func ValidateBuiltinPassword(password string) error {
	return validateBuiltinPassword(password, DefaultBuiltinPasswordPolicy())
}

func validateBuiltinPassword(password string, policy BuiltinPasswordPolicy) error {
	if policy.minimumLength < LowestBuiltinPasswordMinimumLength || policy.minimumLength > MaximumBuiltinPasswordLength {
		return errors.New("invalid built-in password policy")
	}
	password = norm.NFC.String(password)
	length := utf8.RuneCountInString(password)
	if length < policy.minimumLength {
		return &AppError{Kind: KindValidation, Field: "password", Message: fmt.Sprintf("password must contain at least %d characters", policy.minimumLength)}
	}
	if length > MaximumBuiltinPasswordLength {
		return &AppError{Kind: KindValidation, Field: "password", Message: fmt.Sprintf("password must contain at most %d characters", MaximumBuiltinPasswordLength)}
	}
	if policy.checkCommonPassword {
		if _, found := blockedPasswords[strings.ToLower(password)]; found || personpassword.Common(password) {
			return &AppError{Kind: KindValidation, Field: "password", Message: "password is a common one; choose another"}
		}
	}
	return nil
}

func hashPassword(password string) (string, error) {
	password = norm.NFC.String(password)
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func verifyPassword(encoded, password string) (bool, error) {
	password = norm.NFC.String(password)
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid password hash encoding")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported password hash version")
	}
	var memory uint32
	var iterations uint32
	var parallelism uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil {
		return false, errors.New("invalid password hash parameters")
	}
	if memory < 8*1024 || memory > 1024*1024 || iterations < 1 || iterations > 20 || parallelism < 1 || parallelism > 16 {
		return false, errors.New("unsafe password hash parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false, errors.New("invalid password hash salt")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 {
		return false, errors.New("invalid password hash value")
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// dummyPasswordHash is verified for unknown usernames, so a login attempt
// costs one hash either way. It is computed once: computing it per attempt
// made unknown usernames measurably slower than wrong passwords.
var dummyPasswordHash = sync.OnceValue(func() string {
	salt := []byte("grant-dummy-salt")
	key := argon2.IDKey([]byte("not-a-real-password"), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
})

func loginIdentifierDigest(username string) []byte {
	digest := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	return digest[:]
}

// ConfigureAdministratorPassword installs the recovery password supplied by
// the deployment. It may be called once, during process startup. Grant never
// persists or changes this password; changing management_ui.admin_password and
// restarting is the only rotation path.
func (s *Service) ConfigureAdministratorPassword(ctx context.Context, password string, policy BuiltinPasswordPolicy) error {
	if s.administratorPasswordHash != "" {
		return errors.New("administrator password is already configured")
	}
	if err := validateBuiltinPassword(password, policy); err != nil {
		return err
	}
	encoded, err := hashPassword(password)
	if err != nil {
		return err
	}
	s.administratorPasswordHash = encoded
	// A restart is the configuration boundary. Revoke surviving recovery
	// sessions so changing the deployment secret takes effect immediately.
	_, err = s.pool.Exec(ctx, `UPDATE web_sessions session SET revoked_at=transaction_timestamp()
		FROM users account WHERE session.user_id=account.id AND account.is_break_glass
		  AND session.credential_type=$1 AND session.revoked_at IS NULL`, credentialBuiltin)
	return err
}

func generateSessionToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate web session: %w", err)
	}
	return sessionPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func validateSessionToken(token string) bool {
	if !strings.HasPrefix(token, sessionPrefix) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, sessionPrefix))
	return err == nil && len(raw) == 32
}

func sessionDigest(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

// loginBuiltin verifies a local password and creates an opaque server-side
// browser session; its failures have one public shape. It counts attempts for the username, and when the visitor's
// address is known, for the username at that address. Attempts at one such
// name run one at a time, so the lock can't be raced past.
func (s *Service) loginBuiltin(ctx context.Context, attempt PasswordAttempt) (WebSession, error) {
	username := strings.TrimSpace(attempt.Username)
	identifier := loginIdentifierDigest(username)
	if attempt.Address != "" {
		identifier = loginIdentifierDigest(username + "\x00" + addressKey(attempt.Address))
	}
	if err := s.admitAddress(ctx, attempt.Address); err != nil {
		return WebSession{}, err
	}
	var principal Principal
	err := s.pool.QueryRow(ctx, `SELECT id::text,username FROM users
		WHERE username=$1 AND username=$2 AND status='active' AND is_break_glass`, username, BreakGlassUsername).
		Scan(&principal.UserID, &principal.Username)
	if errors.Is(err, pgx.ErrNoRows) {
		principal = Principal{}
	} else if err != nil {
		return WebSession{}, err
	}
	lease, err := accountstate.AcquireSignIn(ctx, s.pool, identifier)
	if err != nil {
		return WebSession{}, err
	}
	defer lease.Close()
	transact := leaseTransactor(lease)
	browser := browserDigest(attempt.KnownBrowser)
	var known bool
	var lockedUntil time.Time
	if err := lease.Transact(ctx, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		if lockedUntil, err = accountstate.LockedUntil(txCtx, tx, identifier); err != nil || principal.UserID == "" || browser == nil {
			return err
		}
		known, err = accountstate.KnownBrowser(txCtx, tx, browser, principal.UserID)
		return err
	}); err != nil {
		return WebSession{}, err
	}
	if !lockedUntil.IsZero() && !known {
		return s.lockedOut(ctx, transact, credentialBuiltin, identifier, lockedUntil)
	}

	encoded := s.administratorPasswordHash
	if encoded == "" {
		encoded = dummyPasswordHash()
		principal = Principal{}
	}
	valid, err := verifyPassword(encoded, attempt.Password)
	if err != nil {
		return WebSession{}, err
	}
	if principal.UserID == "" || !valid {
		return s.wrongPassword(ctx, transact, credentialBuiltin, identifier, browser, known, principal.UserID)
	}
	session, err := s.finishPasswordSignIn(ctx, transact, principal, credentialBuiltin, attempt)
	if err == nil && !session.Confirmation {
		breakGlassSignIns.Add(1)
	}
	return session, err
}

// breakGlassSignIns counts administrator's sign-ins in this process, for an
// alert: the emergency account should hardly ever be used.
var breakGlassSignIns atomic.Int64

// addressKey groups IPv6 visitors by /64, the smallest block one subscriber
// usually controls, so they cannot get a fresh count from every address in it.
func addressKey(address string) string {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if parsed.Is6() && !parsed.Is4In6() {
		return netip.PrefixFrom(parsed, 64).Masked().String()
	}
	return parsed.Unmap().String()
}

func (s *Service) AuthenticateWebSession(ctx context.Context, token string) (Principal, error) {
	if !validateSessionToken(token) {
		return Principal{}, &AppError{Kind: KindUnauthorized, Message: "a valid web session is required"}
	}
	var principal Principal
	var credentialType string
	var confirmedUntil *time.Time
	err := s.pool.QueryRow(ctx, `UPDATE web_sessions session
		SET last_seen_at=transaction_timestamp(),
			idle_expires_at=LEAST(session.absolute_expires_at,transaction_timestamp()+$2*interval '1 second')
		FROM users u,account_security_state security,account_sign_in_state configuration
		WHERE session.token_hash=$1 AND session.user_id=u.id
		  AND security.user_id=u.id
		  AND session.credential_version=security.credential_version
		  AND session.lifecycle_version=security.lifecycle_version
		  AND (session.credential_type<>'oidc' OR session.authentication_version=security.authentication_version)
		  AND (session.credential_type='builtin_password' OR session.sign_in_revision=configuration.revision)
		  AND session.revoked_at IS NULL
		  AND session.idle_expires_at>transaction_timestamp()
		  AND session.absolute_expires_at>transaction_timestamp()
		  AND u.status='active'
		RETURNING u.id::text,u.username,session.id::text,session.credential_type,
			CASE WHEN session.confirmed_at>transaction_timestamp()-$3*interval '1 second' THEN session.confirmed_at+$3*interval '1 second' END`, sessionDigest(token), int64(accountstate.SessionIdle/time.Second),
		int64(ConfirmedFor/time.Second)).Scan(&principal.UserID, &principal.Username, &principal.CredentialID, &credentialType, &confirmedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, &AppError{Kind: KindUnauthorized, Message: "a valid web session is required"}
	}
	principal.SignedInWith = map[string]string{credentialBuiltin: BreakGlassUsername, credentialLDAP: SignInLDAP, credentialOIDC: SignInOIDC}[credentialType]
	if confirmedUntil != nil {
		principal.ConfirmedUntil = *confirmedUntil
	}
	return principal, err
}

func (s *Service) RevokeWebSession(ctx context.Context, token string) error {
	if !validateSessionToken(token) {
		return nil
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		var sessionID, userID string
		err := tx.QueryRow(ctx, `UPDATE web_sessions SET revoked_at=transaction_timestamp()
			WHERE token_hash=$1 AND revoked_at IS NULL RETURNING id::text,user_id::text`, sessionDigest(token)).Scan(&sessionID, &userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "web_session.revoked", map[string]string{"session_id": sessionID, "user_id": userID})
	})
}

// PasswordHashParameters is exposed for operational diagnostics without
// exposing a credential or salt.
func PasswordHashParameters() string {
	return "argon2id m=" + strconv.Itoa(argonMemory) + "KiB,t=" + strconv.Itoa(argonIterations) + ",p=" + strconv.Itoa(argonParallelism)
}
