// Package accountstate owns shared security state and exclusion. It has no
// management principal or HTTP dependency and does not issue credentials.
package accountstate

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	PolicyLock           = "grant:person-password-policy:v1"
	UserLockPrefix       = "grant:person-password:v1:"
	LockBudget           = 2 * time.Second
	TransactionBudget    = 3 * time.Second
	OperationBudget      = 15 * time.Second
	DirectoryWriteBudget = 5 * time.Second
	// DirectoryCheckBudget bounds the directory's part of a password check
	// on both sites, or ldap.operation_timeout if that is shorter: the
	// person's lease holds a database connection meanwhile.
	DirectoryCheckBudget = 5 * time.Second
)

// ErrOperationInProgress means another password write for the person is still
// running.
var ErrOperationInProgress = errors.New("another password change for this person is still running")

type DB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

type State struct {
	EmailVersion, CredentialVersion, RecoveryVersion        int64
	AuthenticationVersion, LifecycleVersion, SignInRevision int64
	VerifiedEmailVersion                                    *int64
}

// Read assumes the caller already locked the user when lock is true.
func Read(ctx context.Context, db DB, userID string, lock bool) (State, error) {
	query := `SELECT email_version,credential_version,recovery_version,
		authentication_version,lifecycle_version,verified_email_version,
		(SELECT revision FROM account_sign_in_state)
		FROM account_security_state WHERE user_id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	var state State
	err := db.QueryRow(ctx, query, userID).Scan(&state.EmailVersion, &state.CredentialVersion,
		&state.RecoveryVersion, &state.AuthenticationVersion, &state.LifecycleVersion,
		&state.VerifiedEmailVersion, &state.SignInRevision)
	return state, err
}

// LockUsers takes transaction locks in canonical UUID order before any user
// row locks. UUIDs are canonicalized by PostgreSQL, not caller spelling.
func LockUsers(ctx context.Context, tx pgx.Tx, userIDs ...string) error {
	lockCtx, cancel := context.WithTimeout(ctx, LockBudget)
	defer cancel()
	ids := make([]string, 0, len(userIDs))
	for _, id := range userIDs {
		var canonical string
		if err := tx.QueryRow(lockCtx, `SELECT $1::uuid::text`, id).Scan(&canonical); err != nil {
			return err
		}
		ids = append(ids, canonical)
	}
	sort.Strings(ids)
	for i, id := range ids {
		if i > 0 && id == ids[i-1] {
			continue
		}
		if _, err := tx.Exec(lockCtx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, UserLockPrefix+id); err != nil {
			return fmt.Errorf("account exclusion lock: %w", err)
		}
	}
	return nil
}

func InvalidatePassword(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, `SELECT grant_invalidate_account($1,'password')`, userID)
	return err
}

// Lease pins the connection that owns session advisory locks across short
// transactions and exactly one external password attempt. Never use it from
// concurrent goroutines; database ownership is checked before/after dispatch.
type Lease struct {
	conn         *pgxpool.Conn
	keys         []int64
	sharedPolicy bool
}

func AcquirePassword(ctx context.Context, pool *pgxpool.Pool, userID string) (*Lease, error) {
	return acquire(ctx, pool, userID, true)
}

// AcquirePolicy excludes all password writers while policy is edited/projected.
func AcquirePolicy(ctx context.Context, pool *pgxpool.Pool) (*Lease, error) {
	return acquire(ctx, pool, "", false)
}

// AcquireSignIn serializes sign-in attempts, in My account or management,
// for a typed name that is no eligible person's, such as a username that
// doesn't exist, or for administrator at one address. It
// takes the same two locks AcquirePassword does (the shared policy lock and
// one exclusive lock), on the same kind of pinned connection, so an unknown
// name costs Grant the same work as a real one and its timing tells nobody
// which names exist; and attempts at one name, real or not, run one at a
// time, so the lockout counted inside the lease can't be raced past.
// identifier is the throttle key of the typed name.
func AcquireSignIn(ctx context.Context, pool *pgxpool.Pool, identifier []byte) (*Lease, error) {
	return acquireNamed(ctx, pool, SignInLockPrefix+hex.EncodeToString(identifier), "", true)
}

// SignInLockPrefix names AcquireSignIn's lock; it can't collide with
// UserLockPrefix's, which is followed by a UUID.
const SignInLockPrefix = "grant.account-sign-in:"

func acquire(ctx context.Context, pool *pgxpool.Pool, userID string, shared bool) (*Lease, error) {
	return acquireNamed(ctx, pool, "", userID, shared)
}

// acquireNamed takes the policy lock and then either the named lock or the
// user's lock.
func acquireNamed(ctx context.Context, pool *pgxpool.Pool, name, userID string, shared bool) (*Lease, error) {
	lockCtx, cancel := context.WithTimeout(ctx, LockBudget)
	defer cancel()
	conn, err := pool.Acquire(lockCtx)
	if err != nil {
		return nil, err
	}
	lease := &Lease{conn: conn, sharedPolicy: shared}
	names := []string{PolicyLock}
	if name != "" {
		names = append(names, name)
	} else if userID != "" {
		var canonical string
		if err := conn.QueryRow(lockCtx, `SELECT $1::uuid::text`, userID).Scan(&canonical); err != nil {
			lease.discard()
			return nil, err
		}
		names = append(names, UserLockPrefix+canonical)
	}
	for i, name := range names {
		var key int64
		if err := conn.QueryRow(lockCtx, `SELECT hashtextextended($1,0)`, name).Scan(&key); err != nil {
			lease.discard()
			return nil, err
		}
		query := `SELECT pg_advisory_lock($1)`
		if i == 0 && shared {
			query = `SELECT pg_advisory_lock_shared($1)`
		}
		if _, err := conn.Exec(lockCtx, query, key); err != nil {
			// A canceled query can have acquired the lock before cancellation.
			// Destroy the session instead of returning ambiguous ownership.
			lease.discard()
			return nil, fmt.Errorf("password exclusion lock: %w", err)
		}
		lease.keys = append(lease.keys, key)
	}
	return lease, nil
}

func (l *Lease) Check(ctx context.Context) error {
	if l.conn == nil {
		return errors.New("password lock connection is closed")
	}
	for i, key := range l.keys {
		mode := "ExclusiveLock"
		if i == 0 && l.sharedPolicy {
			mode = "ShareLock"
		}
		var owned bool
		err := l.conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
			WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND objsubid=1
			AND classid=(($1::bigint >> 32) & 4294967295)::oid AND objid=($1::bigint & 4294967295)::oid AND mode=$2)`, key, mode).Scan(&owned)
		if err != nil {
			return err
		}
		if !owned {
			return errors.New("password exclusion lock ownership was lost")
		}
	}
	return nil
}

func (l *Lease) Transact(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	txCtx, cancel := context.WithTimeout(ctx, TransactionBudget)
	defer cancel()
	if err := l.Check(txCtx); err != nil {
		return err
	}
	tx, err := l.conn.BeginTx(txCtx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), TransactionBudget)
		defer cleanupCancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if err := fn(txCtx, tx); err != nil {
		return err
	}
	return tx.Commit(txCtx)
}

// Close explicitly releases locks in reverse order. Any ambiguity destroys
// the pooled session; Release alone does not reset session advisory locks.
func (l *Lease) Close() error {
	if l.conn == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), LockBudget)
	defer cancel()
	for i := len(l.keys) - 1; i >= 0; i-- {
		query := `SELECT pg_advisory_unlock($1)`
		if i == 0 && l.sharedPolicy {
			query = `SELECT pg_advisory_unlock_shared($1)`
		}
		var unlocked bool
		if err := l.conn.QueryRow(ctx, query, l.keys[i]).Scan(&unlocked); err != nil || !unlocked {
			l.discard()
			return errors.New("password lock release uncertain; connection discarded")
		}
	}
	l.conn.Release()
	l.conn = nil
	return nil
}

func (l *Lease) discard() {
	if l.conn != nil {
		conn := l.conn.Hijack()
		l.conn = nil
		ctx, cancel := context.WithTimeout(context.Background(), LockBudget)
		defer cancel()
		_ = conn.Close(ctx)
	}
}
