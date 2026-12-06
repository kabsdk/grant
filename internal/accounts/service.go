package accounts

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"grant/internal/accountconfig"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/profile"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Error contains a fixed public category only. Database/directory errors never
// become browser diagnostics.
type Error struct {
	Code        string
	OperationID *p.ID
	// RetryAt is when a rate_limited request may be made again.
	RetryAt time.Time
	// Resumed, when the directory refused a password set from a link, is
	// the link's new session: the person chooses another password with it.
	Resumed *p.ResetCredential
}

func (e *Error) Error() string { return "account command: " + e.Code }

// AccountCode lets management explain a refusal without importing this package.
func (e *Error) AccountCode() string { return e.Code }
func denied(code string) error       { return &Error{Code: code} }
func limited(until time.Time) error  { return &Error{Code: "rate_limited", RetryAt: until} }

// confirmEmail confirms the person's current address. Another person may
// already have confirmed it, since an address counts as taken only once
// confirmed; that refuses with email_in_use and changes nothing.
func confirmEmail(ctx context.Context, tx pgx.Tx, userID string) error {
	var confirmed bool
	if err := tx.QueryRow(ctx, `SELECT grant_confirm_email($1)`, userID).Scan(&confirmed); err != nil {
		return err
	}
	if !confirmed {
		return denied("email_in_use")
	}
	return nil
}

type PasswordVerifier interface {
	VerifyPassword(context.Context, string, string) error
}

// Service owns only account commands and uses its own bounded pool. It never
// creates an application.Principal or calls an administrative patch command.
type Service struct {
	pool                *pgxpool.Pool
	config              accountconfig.Config
	verifier            PasswordVerifier
	recorder            change.Recorder
	revision            int64
	method              string
	mail                *accountmail.Store
	password            NativePasswordWriter
	enrollmentDirectory EnrollmentDirectory
	recovery            bool
	catalog             Catalog
	oidc                OIDCProvider
}

// New starts the selfservice commands. Changing a password or email asks for
// the current LDAP password whatever selfservice signs in with, so verifier
// is required.
func New(ctx context.Context, pool *pgxpool.Pool, config accountconfig.Config, verifier PasswordVerifier, recorder change.Recorder) (*Service, error) {
	if recorder == nil {
		recorder = change.PostgresRecorder{}
	}
	if verifier == nil {
		return nil, fmt.Errorf("%w: selfservice sign-in needs the ldap section", accountconfig.ErrConfiguration)
	}
	s := &Service{pool: pool, config: config, verifier: verifier, recorder: recorder}
	if err := pool.QueryRow(ctx, `SELECT method,revision FROM account_sign_in_state`).Scan(&s.method, &s.revision); err != nil {
		return nil, denied("temporarily_unavailable")
	}
	return s, nil
}

// Disable runs when grant.yaml has no selfservice_ui. It ends selfservice
// sessions, cancels open links and recovery requests, and drops their unsent
// mail, so turning selfservice on again later revives nothing from before.
func Disable(ctx context.Context, pool *pgxpool.Pool, recorder change.Recorder) error {
	if recorder == nil {
		recorder = change.PostgresRecorder{}
	}
	s := &Service{pool: pool, recorder: recorder}
	if err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp()
		 WHERE revoked_at IS NULL AND family IN ('account','preauthentication','oidc_correlation')`)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return s.event(ctx, tx, "account_portal.disabled", "", "", map[string]string{"revoked_sessions": strconv.FormatInt(tag.RowsAffected(), 10)})
	}); err != nil {
		return err
	}
	for _, purpose := range []string{"current_verification", "email_change", "enrollment"} {
		if err := s.disableWorkflows(ctx, purpose); err != nil {
			return err
		}
	}
	return s.disableRecovery(ctx)
}

func digest(value string) []byte { sum := sha256.Sum256([]byte(value)); return sum[:] }
func secret() (p.Secret, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", denied("temporarily_unavailable")
	}
	return p.Secret(base64.RawURLEncoding.EncodeToString(raw[:])), nil
}
func csrf(token p.Secret, family p.Family) p.Secret {
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(token))
	h := hmac.New(sha256.New, raw)
	h.Write([]byte("grant-account-csrf:v1:" + string(family)))
	return p.Secret(base64.RawURLEncoding.EncodeToString(h.Sum(nil)))
}
func stamp(t time.Time) p.Time { return p.Time(t.UTC().Format(time.RFC3339Nano)) }

func (s *Service) transact(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, accountstate.TransactionBudget)
	defer cancel()
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return denied("temporarily_unavailable")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err = fn(ctx, tx); err == nil {
		err = tx.Commit(ctx)
	}
	return safeError(err)
}

func (s *Service) event(ctx context.Context, tx pgx.Tx, kind, userID, sessionID string, data map[string]string) error {
	if data == nil {
		data = map[string]string{}
	}
	if userID != "" {
		data["user_id"] = userID
	}
	ctx = change.WithSource(ctx, "account")
	ctx = change.WithActor(ctx, userID)
	if sessionID != "" {
		ctx = change.WithCredential(ctx, "account_session", sessionID)
	} else if strings.HasPrefix(kind, "oidc_identity.") || data["method"] == "oidc" {
		ctx = change.WithCredential(ctx, "oidc", "")
	} else if kind == "account_login.failed" || kind == "account_session.created" {
		ctx = change.WithCredential(ctx, "ldap_password", "")
	} else {
		ctx = change.WithCredential(ctx, "", "")
	}
	event, err := change.NewGenericEvent(kind, data, time.Now().UTC())
	if err != nil {
		return err
	}
	return s.recorder.Record(ctx, tx, event)
}

// Context validates exact families and all current security versions. Reads
// reproduce CSRF but never slide idle/absolute expiry.
func (s *Service) Context(ctx context.Context, token p.Secret, families []p.Family) (*p.Context, error) {
	if !p.ValidSecret(string(token)) {
		return nil, denied("authentication_required")
	}
	var family p.Family
	var expires time.Time
	err := s.pool.QueryRow(ctx, `SELECT family,LEAST(idle_expires_at,absolute_expires_at) FROM account_sessions
		WHERE token_hash=$1 AND revoked_at IS NULL AND idle_expires_at>clock_timestamp()
		AND absolute_expires_at>clock_timestamp() AND (family IN ('enrollment','reset') OR (sign_in_revision=$2
		AND sign_in_revision=(SELECT revision FROM account_sign_in_state WHERE method=$3)))`, digest(string(token)), s.revision, s.method).Scan(&family, &expires)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, denied("authentication_required")
		}
		return nil, denied("temporarily_unavailable")
	}
	allowed := false
	for _, f := range families {
		if family == f {
			allowed = true
		}
	}
	if !allowed {
		return nil, denied("authentication_required")
	}
	if family == p.AccountFamily || family == p.EnrollmentFamily || family == p.ResetFamily {
		if _, err := accountstate.SessionUser(ctx, s.pool, digest(string(token)), string(family)); err != nil {
			if errors.Is(err, accountstate.ErrInvalidAuthority) {
				return nil, denied("authentication_required")
			}
			return nil, denied("temporarily_unavailable")
		}
	}
	return &p.Context{Family: string(family), CSRFToken: csrf(token, family), ExpiresAt: stamp(expires)}, nil
}

func (s *Service) browser(token p.Secret, family p.Family, b p.BrowserContext) error {
	if b.Origin != s.config.Origin {
		return denied("origin_invalid")
	}
	if subtle.ConstantTimeCompare([]byte(b.CSRFToken), []byte(csrf(token, family))) != 1 {
		return denied("csrf_invalid")
	}
	return nil
}

// countAttempt adds one attempt to a durable window and returns how many it
// now holds, never more than limit+1, and when the window ends. Even rejected
// attempts are committed by admission.
func countAttempt(ctx context.Context, tx pgx.Tx, scope, key string, limit, seconds int) (int, time.Time, error) {
	var attempts int
	var ends time.Time
	err := tx.QueryRow(ctx, `INSERT INTO account_admission_buckets(scope,key_hash,window_started_at,attempts)
		VALUES($1,$2,clock_timestamp(),1) ON CONFLICT(scope,key_hash) DO UPDATE SET
		attempts=CASE WHEN account_admission_buckets.window_started_at<=clock_timestamp()-make_interval(secs=>$3)
		 THEN 1 ELSE LEAST(account_admission_buckets.attempts+1,$4+1) END,
		window_started_at=CASE WHEN account_admission_buckets.window_started_at<=clock_timestamp()-make_interval(secs=>$3)
		 THEN clock_timestamp() ELSE account_admission_buckets.window_started_at END
		RETURNING attempts,window_started_at+make_interval(secs=>$3)`, scope, digest(key), seconds, limit).Scan(&attempts, &ends)
	return attempts, ends, err
}

// budget counts one attempt and reports whether it is within the limit, and
// when the window ends.
func budget(ctx context.Context, tx pgx.Tx, scope, key string, limit, seconds int) (bool, time.Time, error) {
	attempts, ends, err := countAttempt(ctx, tx, scope, key, limit, seconds)
	return attempts <= limit, ends, err
}

// clientBudget counts one attempt from a client and reports whether it is
// admitted. No address can be starved by others: the first reserved attempts
// an address makes in a window are admitted without looking at the global
// budget. Only its attempts beyond those count against the global budget and
// can be refused by it, so a few addresses that use the global budget up hold
// back only themselves and other heavy users. An address over its own limit
// is refused without touching the global budget. The global limit stays a
// safety net against many addresses at once.
//
// An IPv6 client is also counted per /48, against twice its own limit, and
// its reserved attempts are the /48's, not each /64's. One subscriber gets a
// /64 at least, so a /64 is the smallest key that doesn't let one person's
// privacy addresses multiply their limit; but a /48 is 65,536 /64s and free
// from tunnel brokers, so per /64 alone one attacker would count as 65,536
// clients, each with its own limit and its own attempts past the global
// budget, enough to keep the recovery queue full and real requests from
// being sent. Per /48 that attacker is one client again. A household has
// one /48 or less, so it loses nothing.
//
// A refused client is also told when the window that refused it ends.
func clientBudget(ctx context.Context, tx pgx.Tx, purpose string, ip *p.ClientIP, global, perIP, reserved, window int) (clientVerdict, time.Time, error) {
	attempts, ends, err := countAttempt(ctx, tx, purpose+"_ip", ipKey(ip), perIP, window)
	if err != nil || attempts > perIP {
		return clientOverOwnLimit, ends, err
	}
	if network, ok := ipNetworkKey(ip); ok {
		if attempts, ends, err = countAttempt(ctx, tx, purpose+"_net", network, 2*perIP, window); err != nil || attempts > 2*perIP {
			return clientOverOwnLimit, ends, err
		}
	}
	if attempts <= reserved {
		return clientAdmitted, time.Time{}, nil
	}
	allowed, ends, err := budget(ctx, tx, purpose+"_global", "global", global, window)
	if err != nil || !allowed {
		return clientOverGlobalLimit, ends, err
	}
	return clientAdmitted, time.Time{}, nil
}

// clientVerdict is what clientBudget decided. On an error it is never
// clientAdmitted.
type clientVerdict int

const (
	clientAdmitted clientVerdict = iota
	// clientOverOwnLimit: this address or its network alone made too many
	// attempts. That depends on nothing but the client, so telling it gives
	// nothing away.
	clientOverOwnLimit
	// clientOverGlobalLimit: all clients together did, and this one has used
	// its reserved attempts.
	clientOverGlobalLimit
)

func clientAddress(ip *p.ClientIP) string {
	if ip == nil {
		return "unspecified"
	}
	return string(*ip)
}

// ipKey groups IPv6 clients by /64, the smallest block one subscriber
// usually controls. ipNetworkKey groups them further (clientBudget says why).
func ipKey(ip *p.ClientIP) string {
	if ip == nil {
		return "unspecified"
	}
	addr, err := netip.ParseAddr(string(*ip))
	if err != nil {
		return string(*ip)
	}
	if addr.Is6() && !addr.Is4In6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.Unmap().String()
}

// ipNetworkKey is an IPv6 client's /48, the most one subscriber usually
// gets; IPv4 clients have none.
func ipNetworkKey(ip *p.ClientIP) (string, bool) {
	if ip == nil {
		return "", false
	}
	addr, err := netip.ParseAddr(string(*ip))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return "", false
	}
	return netip.PrefixFrom(addr, 48).Masked().String(), true
}

func (s *Service) admit(ctx context.Context, purpose string, ip *p.ClientIP) error {
	allowed := false
	var until time.Time
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		global, perIP, reserved, window := 300, 30, 10, 600
		if purpose == "login" || purpose == "fresh" || purpose == "oidc" {
			global, perIP, reserved, window = 100, 20, 5, 900
		}
		verdict, ends, err := clientBudget(ctx, tx, purpose, ip, global, perIP, reserved, window)
		if err != nil {
			return err
		}
		allowed, until = verdict == clientAdmitted, ends
		_, err = tx.Exec(ctx, `DELETE FROM account_admission_buckets WHERE (scope,key_hash) IN
		 (SELECT scope,key_hash FROM account_admission_buckets WHERE window_started_at<clock_timestamp()-interval '1 day' LIMIT 100)`)
		return err
	})
	if err != nil {
		return err
	}
	if !allowed {
		log.Printf("selfservice: %s rate limit reached for client %s", purpose, ipKey(ip))
		return limited(until)
	}
	return nil
}

func (s *Service) CreatePreauthentication(ctx context.Context, request p.PreauthRequest) (*p.PreauthIssued, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if request.Origin != s.config.Origin {
		return nil, denied("origin_invalid")
	}
	if err := s.admit(ctx, "preauth", request.ClientIP); err != nil {
		return nil, err
	}
	token, err := secret()
	if err != nil {
		return nil, err
	}
	var expires time.Time
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// An expired form that a single sign-on attempt still names stays: the
		// hourly pruning deletes the attempt first, then the form.
		_, err := tx.Exec(ctx, `DELETE FROM account_sessions WHERE id IN (SELECT id FROM account_sessions session
		 WHERE family='preauthentication' AND absolute_expires_at<clock_timestamp()
		 AND NOT EXISTS(SELECT 1 FROM account_tokens token WHERE token.session_id=session.id)
		 AND NOT EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.session_id=session.id)
		 AND NOT EXISTS(SELECT 1 FROM account_oidc_attempts attempt WHERE attempt.initiating_session_id=session.id)
		 LIMIT 100)`)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,sign_in_revision,idle_expires_at,absolute_expires_at)
		 SELECT $1,'preauthentication',revision,clock_timestamp()+make_interval(secs=>$4),clock_timestamp()+make_interval(secs=>$4)
		 FROM account_sign_in_state WHERE method=$3 AND revision=$2 RETURNING absolute_expires_at`, digest(string(token)), s.revision, s.method,
			accountstate.StepLifetime.Seconds()).Scan(&expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("mode_disabled")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &p.PreauthIssued{Family: "preauthentication", Token: token, CSRFToken: csrf(token, p.PreauthenticationFamily), ExpiresAt: stamp(expires)}, nil
}

func (s *Service) LoginLDAP(ctx context.Context, token p.Secret, request p.LDAPSignIn) (*p.AccountCredential, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	// A site that signs in with single sign-on never accepts the directory
	// password as a sign-in; hiding the form is not the protection. The
	// verifier is there either way, because password and email changes check
	// the current password whatever the site signs in with.
	if s.verifier == nil || s.config.SignInMethod != "ldap" {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{p.PreauthenticationFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(token, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if err := s.admit(ctx, "login", request.BrowserContext.ClientIP); err != nil {
		return nil, err
	}
	username := string(request.Username)
	if request.Password == "" {
		return nil, denied("authentication_failed")
	}
	identifier := throttleKey(username)
	var userID, status, kind string
	var protected bool
	var before accountstate.State
	err := s.pool.QueryRow(ctx, `SELECT u.id::text,u.status,u.kind,u.is_break_glass,security.credential_version,
		security.lifecycle_version,configuration.revision FROM users u JOIN account_security_state security ON security.user_id=u.id
		CROSS JOIN account_sign_in_state configuration WHERE username=$1`, username).Scan(&userID, &status, &kind, &protected, &before.CredentialVersion, &before.LifecycleVersion, &before.SignInRevision)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, denied("temporarily_unavailable")
	}
	eligible := err == nil && status == "active" && kind == "person" && !protected && username != "administrator"
	// Every typed name takes a lease before its lock is read, and keeps it
	// until the failure is counted. So attempts at one name run one at a
	// time: requests already in flight can't all reach LDAP before the first
	// failure locks the account, as they could when the lock was read first.
	// An unknown name takes an equivalent lease, so it costs the same work
	// as a real one and timing doesn't tell which names exist.
	var lease *accountstate.Lease
	if eligible {
		lease, err = accountstate.AcquirePassword(ctx, s.pool, userID)
	} else {
		lease, err = accountstate.AcquireSignIn(ctx, s.pool, identifier)
	}
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	defer lease.Close()
	var locked, blocked, known bool
	if err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT COALESCE(locked_until>clock_timestamp(),false) FROM login_throttles WHERE identifier_hash=$1`, identifier).Scan(&locked)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !eligible {
			return nil
		}
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND state='claimed')`, userID).Scan(&blocked); err != nil {
			return err
		}
		known, err = knownBrowser(ctx, tx, request.KnownBrowser, userID)
		return err
	}); err != nil {
		return nil, denied("temporarily_unavailable")
	}
	if blocked {
		return nil, denied("authentication_failed")
	}
	// A locked account still takes a password from a browser the person has
	// signed in with before: others' guessing locks the account, and must not
	// keep the person out. Unknown names lock the same way, so saying the
	// account is locked tells nobody whether it exists.
	if locked && !known {
		return nil, denied("temporarily_locked")
	}
	// Unknown/ineligible people take the same bounded LDAP verification path.
	verifyCtx, cancel := context.WithTimeout(ctx, accountstate.DirectoryCheckBudget)
	verifyErr := s.verifier.VerifyPassword(verifyCtx, username, string(request.Password))
	if verifyErr == nil {
		verifyErr = verifyCtx.Err()
	}
	unreachable := errors.Is(verifyErr, accountstate.ErrDirectoryUnavailable) || verifyCtx.Err() != nil
	cancel()
	// A directory that can't answer says nothing about the password, so
	// nothing is counted, for the name or for a known browser.
	if unreachable {
		log.Printf("selfservice: sign-in unavailable: %v", verifyErr)
		return nil, denied("directory_unavailable")
	}
	if !eligible || verifyErr != nil {
		// Counted on the lease's own connection, before the lease is released,
		// so the next attempt at this name already sees it.
		if err := lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if known {
				return s.failedKnownBrowser(ctx, tx, request.KnownBrowser, userID, identifier, request.BrowserContext.ClientIP)
			}
			return s.failedLoginTx(ctx, tx, identifier, "sign_in", request.BrowserContext.ClientIP)
		}); err != nil {
			return nil, denied("temporarily_unavailable")
		}
		return nil, denied("authentication_failed")
	}
	issued, err := secret()
	if err != nil {
		return nil, err
	}
	var expires time.Time
	var browser p.Secret
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT status,kind,is_break_glass FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&status, &kind, &protected); err != nil {
			return err
		}
		after, err := accountstate.Read(ctx, tx, userID, true)
		if err != nil {
			return err
		}
		if status != "active" || kind != "person" || protected || before.CredentialVersion != after.CredentialVersion || before.LifecycleVersion != after.LifecycleVersion || before.SignInRevision != after.SignInRevision || after.SignInRevision != s.revision {
			return denied("authentication_failed")
		}
		// Consume the exact preauth atomically; concurrent login/replay can issue
		// at most one credential. Its token never survives authentication.
		tag, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND family='preauthentication'
		 AND revoked_at IS NULL AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() AND sign_in_revision=$2`, digest(string(token)), s.revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied("authentication_required")
		}
		var sessionID string
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,authentication_method,credential_version,authentication_version,
		 lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
		 VALUES($1,'account',$2,'ldap',$3,$4,$5,$6,clock_timestamp()+make_interval(secs=>$7),clock_timestamp()+make_interval(secs=>$8))
		 RETURNING id::text,idle_expires_at`, digest(string(issued)), userID, after.CredentialVersion, after.AuthenticationVersion, after.LifecycleVersion, s.revision,
			accountstate.SessionIdle.Seconds(), accountstate.SessionAbsolute.Seconds()).Scan(&sessionID, &expires)
		if err != nil {
			return err
		}
		// The failures stay counted: a sign-in proves the person knows the
		// password, not that nobody else is guessing at it, and forgetting
		// them would give a guesser a fresh start each time the person signs
		// in. They expire a day after the last one (failedLoginTx); a known
		// browser isn't held back by them meanwhile.
		if browser, err = rememberBrowser(ctx, tx, request.KnownBrowser, userID); err != nil {
			return err
		}
		return s.event(ctx, tx, "account_session.created", userID, "", map[string]string{"session_id": sessionID})
	})
	if err != nil {
		var safe *Error
		if errors.As(err, &safe) {
			return nil, err
		}
		return nil, denied("temporarily_unavailable")
	}
	return &p.AccountCredential{Family: "account", Token: issued, CSRFToken: csrf(issued, p.AccountFamily), ExpiresAt: stamp(expires),
		KnownBrowser: browser, KnownBrowserExpiresAt: stamp(time.Now().Add(knownBrowserLifetime))}, nil
}

// throttleKey keeps selfservice lockout apart from management's. A public
// attacker must never be able to lock a name out of the private management
// sign-in, least of all the recovery administrator.
func throttleKey(username string) []byte {
	return digest("portal:" + strings.ToLower(strings.TrimSpace(username)))
}

// failedLogin counts a wrong password against the selfservice lockout and
// records who was tried and from where, so repeated guessing is visible in
// the audit log. step is "sign_in" or "password_check".
func (s *Service) failedLogin(ctx context.Context, identifier []byte, step string, ip *p.ClientIP) error {
	return s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return s.failedLoginTx(ctx, tx, identifier, step, ip)
	})
}

// The lockout is accountstate's, under My account's own keys (throttleKey).
const lockFreeFailures = accountstate.LockFreeFailures

// lockFor is how long the failures-th failure in a row locks the name.
func lockFor(failures int) time.Duration { return accountstate.LockFor(failures) }

func (s *Service) failedLoginTx(ctx context.Context, tx pgx.Tx, identifier []byte, step string, ip *p.ClientIP) error {
	if err := accountstate.CountFailure(ctx, tx, identifier); err != nil {
		return err
	}
	return s.event(ctx, tx, "account_login.failed", "", "", map[string]string{
		"identifier_hash": hex.EncodeToString(identifier), "step": step, "client_ip": clientAddress(ip)})
}

type actor struct {
	userID, sessionID string
}

// Lock the user first, then security, then session. Administrative lifecycle /
// password changes use the same row order and cannot slip past this recheck.
func (s *Service) own(ctx context.Context, tx pgx.Tx, token p.Secret) (actor, error) {
	if !p.ValidSecret(string(token)) {
		return actor{}, denied("authentication_required")
	}
	return s.ownHash(ctx, tx, digest(string(token)))
}

func (s *Service) ownHash(ctx context.Context, tx pgx.Tx, tokenHash []byte) (actor, error) {
	var a actor
	err := tx.QueryRow(ctx, `SELECT user_id::text FROM account_sessions WHERE token_hash=$1 AND family='account'`, tokenHash).Scan(&a.userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, denied("authentication_required")
	}
	if err != nil {
		return a, err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, a.userID); err != nil {
		return a, err
	}
	if _, err := accountstate.Read(ctx, tx, a.userID, true); err != nil {
		return a, err
	}
	var revision int64
	err = tx.QueryRow(ctx, `SELECT id::text,sign_in_revision FROM account_sessions WHERE token_hash=$1 AND family='account' FOR UPDATE`, tokenHash).Scan(&a.sessionID, &revision)
	if err != nil {
		return a, err
	}
	if revision != s.revision {
		return a, denied("authentication_required")
	}
	if _, err = accountstate.SessionUser(ctx, tx, tokenHash, "account"); errors.Is(err, accountstate.ErrInvalidAuthority) {
		return a, denied("authentication_required")
	}
	return a, err
}
func touch(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `UPDATE account_sessions SET idle_expires_at=LEAST(absolute_expires_at,clock_timestamp()+make_interval(secs=>$2)) WHERE id=$1`,
		id, accountstate.SessionIdle.Seconds())
	return err
}
func policy(ctx context.Context, db accountstate.DB) (p.PasswordPolicy, error) {
	var out p.PasswordPolicy
	var age int64
	err := db.QueryRow(ctx, `SELECT revision,minimum_length,maximum_length,maximum_bytes,maximum_age_seconds,history_count,require_mix,require_special,projection_status FROM person_password_policy`).Scan(&out.Revision, &out.MinimumLength, &out.MaximumLength, &out.MaximumUTF8Bytes, &age, &out.HistoryCount, &out.RequireMix, &out.RequireSpecial, &out.ProjectionState)
	out.MaximumAgeSeconds = json.RawMessage(strconv.FormatInt(age, 10))
	return out, err
}
func (s *Service) PasswordPolicy(ctx context.Context, token p.Secret) (*p.PasswordPolicy, error) {
	if _, err := s.Context(ctx, token, []p.Family{p.PreauthenticationFamily, p.AccountFamily, p.EnrollmentFamily, p.ResetFamily}); err != nil {
		return nil, err
	}
	out, err := policy(ctx, s.pool)
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	return &out, nil
}
func (s *Service) OwnAccount(ctx context.Context, token p.Secret) (*p.Account, error) {
	var out p.Account
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT u.username,u.display_name,u.surname,u.revision,u.email,security.email_version,
		 COALESCE(security.verified_email_version=security.email_version,false) FROM users u JOIN account_security_state security ON security.user_id=u.id WHERE u.id=$1`, a.userID).Scan(&out.Username, &out.Profile.DisplayName, &out.Profile.Surname, &out.Profile.Revision, &out.Email.Address, &out.Email.Version, &out.Email.Verified)
		if err != nil {
			return err
		}
		out.PasswordPolicy, err = policy(ctx, tx)
		if err != nil {
			return err
		}
		out.DirectoryProjection = p.Projection{State: "pending", DesiredEmailVersion: out.Email.Version, Error: "none"}
		var observedVersion int64
		var observedAt time.Time
		var projectionState, projectionError string
		err = tx.QueryRow(ctx, `SELECT observed_email_version,applied_email_version,state,observed_at,error_category FROM account_directory_projection WHERE user_id=$1`, a.userID).
			Scan(&observedVersion, &out.DirectoryProjection.AppliedEmailVersion, &projectionState, &observedAt, &projectionError)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			observed := stamp(observedAt)
			out.DirectoryProjection.ObservedAt = &observed
			if observedVersion == int64(out.Email.Version) {
				out.DirectoryProjection.State, out.DirectoryProjection.Error = projectionState, projectionError
			}
		}
		// The person sees what turns Forgot password off for them, so they
		// know before they need it to ask an administrator instead.
		blockers, err := accountstate.ResetBlockers(ctx, tx, a.userID)
		if err != nil {
			return err
		}
		out.PasswordResetBlockedBy = accountstate.DescribeResetBlockers(blockers)
		out.PasswordMode = "native"
		out.Actions = []string{"update_profile"}
		if s.password != nil && out.PasswordPolicy.ProjectionState == "applied" {
			out.Actions = append(out.Actions, "change_password")
		}
		if s.mail != nil {
			if !out.Email.Verified {
				out.Actions = append(out.Actions, "verify_email")
			}
			var id string
			err = tx.QueryRow(ctx, `SELECT id::text FROM account_workflows WHERE user_id=$1 AND purpose='current_verification'
			 AND email_version=$2 ORDER BY created_at DESC,id DESC LIMIT 1`, a.userID, out.Email.Version).Scan(&id)
			if err == nil {
				out.PendingEmail, err = s.verificationView(ctx, tx, a.userID, id)
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if s.mail != nil {
			out.Actions = append(out.Actions, "change_email")
			var id string
			err = tx.QueryRow(ctx, `SELECT id::text FROM account_workflows WHERE user_id=$1 AND purpose='email_change'
			 ORDER BY created_at DESC,id DESC LIMIT 1`, a.userID).Scan(&id)
			if err == nil {
				out.PendingEmail, err = s.emailChangeView(ctx, tx, a.userID, id)
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		return touch(ctx, tx, a.sessionID)
	})
	return &out, err
}
func (s *Service) UpdateOwnProfile(ctx context.Context, token p.Secret, request p.ProfileUpdate) (*p.Profile, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	// Names are stored in NFC, as management stores them (profile.Normalize).
	displayName, surname := profile.Normalize(strings.TrimSpace(request.DisplayName)), profile.Normalize(strings.TrimSpace(request.Surname))
	// Check the original text too: trimming must not silently hide controls.
	if request.ExpectedRevision < 1 || profile.DisplayName(profile.Normalize(request.DisplayName)) != nil || profile.Surname(profile.Normalize(request.Surname)) != nil ||
		profile.DisplayName(displayName) != nil || profile.Surname(surname) != nil {
		return nil, denied("invalid_request")
	}
	var out p.Profile
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT display_name,surname,revision FROM users WHERE id=$1`, a.userID).Scan(&out.DisplayName, &out.Surname, &out.Revision); err != nil {
			return err
		}
		if out.Revision != request.ExpectedRevision {
			return denied("state_changed")
		}
		if out.DisplayName != displayName || out.Surname != surname {
			if err = tx.QueryRow(ctx, `UPDATE users SET display_name=$1,surname=$2,revision=revision+1,updated_at=clock_timestamp() WHERE id=$3 RETURNING display_name,surname,revision`, displayName, surname, a.userID).Scan(&out.DisplayName, &out.Surname, &out.Revision); err != nil {
				return err
			}
			if err = s.event(ctx, tx, "account_profile.updated", a.userID, a.sessionID, map[string]string{"revision": strconv.FormatInt(int64(out.Revision), 10)}); err != nil {
				return err
			}
		}
		return touch(ctx, tx, a.sessionID)
	})
	return &out, err
}
func (s *Service) Logout(ctx context.Context, token p.Secret, request p.EmptyMutation) error {
	if !p.Valid(request) {
		return denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return err
	}
	return s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, a.sessionID); err != nil {
			return err
		}
		return s.event(ctx, tx, "account_session.revoked", a.userID, a.sessionID, nil)
	})
}
func (s *Service) Rotate(ctx context.Context, token p.Secret, request p.EmptyMutation) (*p.AccountCredential, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	issued, err := secret()
	if err != nil {
		return nil, err
	}
	var expires time.Time
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, a.sessionID); err != nil {
			return err
		}
		var newID string
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,authentication_method,credential_version,authentication_version,
		 lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at) SELECT $1,family,user_id,authentication_method,credential_version,
		 authentication_version,lifecycle_version,sign_in_revision,LEAST(absolute_expires_at,clock_timestamp()+make_interval(secs=>$3)),absolute_expires_at
		 FROM account_sessions WHERE id=$2 RETURNING id::text,idle_expires_at`, digest(string(issued)), a.sessionID,
			accountstate.SessionIdle.Seconds()).Scan(&newID, &expires)
		if err != nil {
			return err
		}
		return s.event(ctx, tx, "account_session.rotated", a.userID, a.sessionID, map[string]string{"session_id": newID})
	})
	if err != nil {
		return nil, err
	}
	return &p.AccountCredential{Family: "account", Token: issued, CSRFToken: csrf(issued, p.AccountFamily), ExpiresAt: stamp(expires)}, nil
}
