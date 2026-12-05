package application

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"grant/internal/change"
	grantpostgres "grant/internal/postgres"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var machineName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

type ErrorKind string

const (
	KindValidation            ErrorKind = "validation"
	KindNotFound              ErrorKind = "not_found"
	KindDuplicate             ErrorKind = "duplicate"
	KindConflict              ErrorKind = "conflict"
	KindCycle                 ErrorKind = "cycle"
	KindImmutable             ErrorKind = "immutable"
	KindPrecondition          ErrorKind = "precondition"
	KindIdempotencyReused     ErrorKind = "idempotency_reused"
	KindIdempotencyInProgress ErrorKind = "idempotency_in_progress"
	KindUnauthorized          ErrorKind = "unauthorized"
	KindForbidden             ErrorKind = "forbidden"
	// KindGoverned marks a group or role that takes requests only: the
	// caller must submit an access request instead of adding directly.
	KindGoverned ErrorKind = "governed"
	// KindUnavailable means Grant is missing something it needs, such as the
	// key for service-account passwords.
	KindUnavailable ErrorKind = "unavailable"
	// KindRateLimited means the caller did this too often; trying again
	// later works.
	KindRateLimited ErrorKind = "rate_limited"
	// KindUnconfirmed refuses a sensitive change until the person at a
	// Management session confirms it's them (ConfirmedFor).
	KindUnconfirmed ErrorKind = "unconfirmed"
)

type AppError struct {
	Kind    ErrorKind
	Field   string
	Message string
}

func (e *AppError) Error() string { return e.Message }

func IsKind(err error, kind ErrorKind) bool {
	var appErr *AppError
	return errors.As(err, &appErr) && appErr.Kind == kind
}

type Service struct {
	pool          *pgxpool.Pool
	recorder      change.Recorder
	posixRange    POSIXIDRange
	posixDefaults POSIXDefaults
	// reservedUsernames are refused for new accounts.
	reservedUsernames map[string]bool
	signInMethod      string
	signInRevision    int64
	ldapPassword      LDAPPasswordVerifier
	oidcIdentity      OIDCIdentityProvider
	// administratorPasswordHash is configured once at process startup from
	// management_ui.admin_password. It is deliberately never read from or written to
	// PostgreSQL.
	administratorPasswordHash string
	// passwordCipher encrypts service-account passwords; nil when no key is
	// configured.
	passwordCipher     PasswordCipher
	personOnboarding   PersonOnboarding
	resetLinks         PersonResetLinks
	personVerification PersonVerification
	accessNotices      AccessNotices
	// ldapSyncWake asks this process's LDAP sync to run now instead of at its
	// next interval.
	ldapSyncWake chan struct{}
}

// PersonOnboarding sends people a link to set their password. A new person
// gets one in the creation transaction when whoever creates them asks for it,
// delivered after commit; administrators send one later with SendPasswordSetup.
type PersonOnboarding interface {
	QueueNewPersonInvitation(context.Context, pgx.Tx, string) error
	SendPasswordSetup(ctx context.Context, userID string) error
}

func (s *Service) ConfigurePersonOnboarding(issuer PersonOnboarding) {
	s.personOnboarding = issuer
	// Selfservice also makes reset links to hand over.
	s.resetLinks, _ = issuer.(PersonResetLinks)
}

func New(ctx context.Context, databaseURL string, recorder change.Recorder) (*Service, error) {
	return NewWithCapacity(ctx, databaseURL, recorder, 0)
}

// NewWithCapacity reserves a pool exclusively for management/reconciliation.
// Zero retains the existing pgx default for deployments without an account edge.
func NewWithCapacity(ctx context.Context, databaseURL string, recorder change.Recorder, max int32) (*Service, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("configure database: %w", err)
	}
	if max != 0 {
		if max < 4 || max > 64 {
			return nil, errors.New("invalid management database budget")
		}
		config.MaxConns = max
	}
	// No statement of management's runs this long; one that does is stuck,
	// and ends instead of holding a connection.
	config.ConnConfig.RuntimeParams["application_name"] = "grant-management"
	config.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("configure database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return NewWithPool(pool, recorder), nil
}

func NewWithPool(pool *pgxpool.Pool, recorder change.Recorder) *Service {
	if recorder == nil {
		recorder = change.NoopRecorder{}
	}
	s := &Service{pool: pool, recorder: recorder, posixRange: defaultPOSIXIDRange(), posixDefaults: DefaultPOSIXDefaults(), ldapSyncWake: make(chan struct{}, 1)}
	s.SetReservedUsernames(nil)
	return s
}

// Ready reports whether management can serve: PostgreSQL answers within a
// second and has this release's schema.
func (s *Service) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return grantpostgres.SchemaCurrent(ctx, s.pool)
}

// WithPool returns a copy of the service that does its database work on pool.
// Selfservice runs management's catalog and request rules this way, on its
// own small pool with short timeouts, so public traffic never takes the
// connections management and LDAP reconciliation need.
func (s *Service) WithPool(pool *pgxpool.Pool) *Service {
	bounded := *s
	bounded.pool = pool
	return &bounded
}

func defaultPOSIXIDRange() POSIXIDRange {
	return POSIXIDRange{Minimum: DefaultPOSIXIDMinimum, Maximum: DefaultPOSIXIDMaximum}
}

func (s *Service) Close() { s.pool.Close() }

func (s *Service) transact(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) // harmless after commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Service) record(ctx context.Context, tx pgx.Tx, kind string, data map[string]string) error {
	event, err := change.NewEvent(kind, data, time.Now().UTC())
	if err != nil {
		return err
	}
	return s.recorder.Record(ctx, tx, event)
}

func (s *Service) recordGeneric(ctx context.Context, tx pgx.Tx, kind string, data map[string]string) error {
	event, err := change.NewGenericEvent(kind, data, time.Now().UTC())
	if err != nil {
		return err
	}
	return s.recorder.Record(ctx, tx, event)
}

func clean(value string) string { return strings.TrimSpace(value) }

// ValidateCanonicalName enforces the public, immutable identifier grammar.
// Callers must not silently normalize names: doing so can turn a typo into a
// write against a different resource than the operator named.
func ValidateCanonicalName(field, value string) error {
	return validateMachineName(field, value)
}

// ValidateCatalogPath validates a group or role name.
func ValidateCatalogPath(field, value, kind string) error {
	return validateTypedName(field, value, kind)
}

func validateMachineName(field, value string) error {
	if !machineName.MatchString(value) {
		return &AppError{Kind: KindValidation, Field: field, Message: field + " must be 1–63 lowercase letters, digits, dots, underscores, or hyphens"}
	}
	return nil
}

// validateUsername checks a new user's name. Dots would make chown's
// user.group form ambiguous, and systemd, Debian's adduser and shadow-utils
// refuse them by default, so names keep to letters, digits and underscores,
// within systemd's 31 characters. Existing names are looked up with the older
// machineName rule, so accounts created before stay usable.
//
// The sign-in timing entry's name is refused on its own, although the rule
// above already refuses its hyphens: loosening the rule must never let a
// person or service account take the entry that unknown usernames bind as.
func validateUsername(value string) error {
	if strings.EqualFold(value, SignInTimingUsername) {
		return &AppError{Kind: KindValidation, Field: "username", Message: "username " + SignInTimingUsername +
			" is reserved for the directory entry Grant's LDAP sign-in uses"}
	}
	if !userName.MatchString(value) {
		return &AppError{Kind: KindValidation, Field: "username", Message: "username must start with a lowercase letter and have only lowercase letters, digits and underscores, at most 31 characters"}
	}
	return nil
}

var (
	userName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	groupName = regexp.MustCompile(`^g_[a-z0-9][a-z0-9._-]{0,29}$`)
	roleName  = regexp.MustCompile(`^r_[a-z0-9][a-z0-9._-]{0,60}$`)
)

// validateTypedName checks a group or role name. Names are flat and unique
// everywhere, and must start with their type's prefix. Grant never adds the
// prefix itself, so the name created is always the name that was typed.
func validateTypedName(field, value, kind string) error {
	switch kind {
	case "group":
		if !groupName.MatchString(value) {
			return &AppError{Kind: KindValidation, Field: field, Message: field +
				" must start with g_, like g_kubernetes_reader, and be at most 32 lowercase letters, digits, dots, underscores, or hyphens"}
		}
	case "role":
		if !roleName.MatchString(value) {
			return &AppError{Kind: KindValidation, Field: field, Message: field +
				" must start with r_, like r_kubernetes_operator, and be at most 63 lowercase letters, digits, dots, underscores, or hyphens"}
		}
	default:
		return validateMachineName(field, value)
	}
	return nil
}

func required(field, value string) error {
	if clean(value) == "" {
		return &AppError{Kind: KindValidation, Field: field, Message: field + " is required"}
	}
	return nil
}

func databaseError(err error, resource string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			switch pgErr.ConstraintName {
			case "users_uid_number_unique":
				return &AppError{Kind: KindDuplicate, Field: "uid_number", Message: "that UID number is already in use"}
			case "groups_gid_number_unique":
				return &AppError{Kind: KindDuplicate, Field: "gid_number", Message: "that GID number is already in use"}
			}
			return &AppError{Kind: KindDuplicate, Message: resource + " already exists"}
		case "23503":
			return &AppError{Kind: KindNotFound, Message: "a referenced resource was not found"}
		case "23001":
			// Raised by the triggers protecting the break-glass identity
			// and the UID/GID numbers.
			return &AppError{Kind: KindImmutable, Message: pgErr.Message}
		case "23514":
			return &AppError{Kind: KindValidation, Message: "the requested relationship is invalid"}
		case "22P02":
			return &AppError{Kind: KindValidation, Message: "an identifier is invalid"}
		}
	}
	return err
}

func scanNotFound(err error, resource string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return &AppError{Kind: KindNotFound, Message: resource + " was not found"}
	}
	return err
}
