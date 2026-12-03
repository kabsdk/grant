package accounts

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/personpassword"
)

const RecoveryQueueLimit = 1000

// recoveryLinkMinutes is how long a link from Forgot password works. The
// page says so, and no other link is sent while one works (liveRecovery).
const recoveryLinkMinutes = 30

var recoveryAccepted = fmt.Sprintf("If this account has a confirmed email address, we have sent a link to it. It works for %d minutes; requesting another reset before the previous link has expired sends nothing. If you have never set a password, ask whoever manages your account to send you one.", recoveryLinkMinutes)

// RecoveryWorker uses reserved private capacity and issues no browser credentials.
func (s *Service) RecoveryWorker(pool *pgxpool.Pool) *Service {
	worker := *s
	worker.pool = pool
	return &worker
}

// ConfigureRecovery is startup wiring for forgotten-password recovery.
func (s *Service) ConfigureRecovery(directory EnrollmentDirectory) error {
	if s.mail == nil || s.password == nil || directory == nil {
		return accountmail.ErrConfiguration
	}
	s.recovery, s.enrollmentDirectory = true, directory
	return nil
}

func (s *Service) disableRecovery(ctx context.Context) error {
	if err := s.disableWorkflows(ctx, "recovery"); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE account_recovery_intake SET state='expired',username=NULL,lease_id=NULL,lease_until=NULL WHERE username IS NOT NULL`)
	return safeError(err)
}

// RequestRecovery never queries users, verification state or LDAP. Every valid
// identifier takes the same bounded intake path, including quota suppression.
// The one refusal it gives, rate_limited, depends on the client's address
// alone.
func (s *Service) RequestRecovery(ctx context.Context, pre p.Secret, request p.RecoveryRequest) (*p.RecoveryAccepted, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if !s.recovery || s.mail == nil || s.password == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, pre, []p.Family{p.PreauthenticationFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(pre, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !validRecoveryRequest(request) {
		return nil, denied("invalid_request")
	}
	limited := false
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		// An address may ask five times in 15 minutes and is told when it
		// is over that: the count is its own and is taken before any
		// username is looked at, so the refusal says nothing about an
		// account. Its first three requests never count against the total
		// for everyone, so others using that up cannot silence it; a request
		// the total refuses is dropped without a word.
		verdict, err := clientBudget(ctx, tx, "recovery", request.BrowserContext.ClientIP, 1000, 5, 3, 900)
		if err != nil {
			return err
		}
		if verdict == clientOverOwnLimit {
			// Committed, not returned as an error, so the attempt is counted.
			limited = true
			return nil
		}
		if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('grant:recovery-intake:v1',0))`); err != nil {
			return err
		}
		// Expired identifiers and leases are removed even during hostile intake.
		if _, err = tx.Exec(ctx, `UPDATE account_recovery_intake SET state='expired',username=NULL,lease_id=NULL,lease_until=NULL WHERE username IS NOT NULL AND expires_at<=clock_timestamp()`); err != nil {
			return err
		}
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM account_recovery_intake WHERE username IS NOT NULL`).Scan(&count); err != nil {
			return err
		}
		if count >= RecoveryQueueLimit {
			return denied("temporarily_unavailable")
		}
		if verdict != clientAdmitted {
			return nil
		}
		// One waiting request per username is enough: it sends the link,
		// and the worker sends no second one while that works. Extra ones
		// would only fill the queue, so they are dropped as quietly as
		// requests over the total; the page is the same either way, so this
		// says nothing about the username either.
		_, err = tx.Exec(ctx, `INSERT INTO account_recovery_intake(username) SELECT $1
		 WHERE NOT EXISTS (SELECT 1 FROM account_recovery_intake WHERE username=$1)`, string(request.Username))
		return err
	})
	if err != nil {
		return nil, err
	}
	if limited {
		log.Printf("selfservice: recovery rate limit reached for client %s", ipKey(request.BrowserContext.ClientIP))
		return nil, denied("rate_limited")
	}
	return &p.RecoveryAccepted{Message: recoveryAccepted}, nil
}

// validRecoveryRequest also needs the client address, which per-address
// quotas depend on.
func validRecoveryRequest(r p.RecoveryRequest) bool {
	return r.BrowserContext.ClientIP != nil && p.Valid(r)
}

type recoveryJob struct {
	id, lease, username string
}

// ProcessRecoveryStep does no SMTP work. Its conditional job completion commits
// in the same transaction as proof and outbox creation, fencing stale workers.
func (s *Service) ProcessRecoveryStep(ctx context.Context) (bool, error) {
	if !s.recovery {
		return false, denied("mode_disabled")
	}
	j := recoveryJob{lease: string(p.CorrelationID())}
	err := s.pool.QueryRow(ctx, `UPDATE account_recovery_intake SET state='leased',lease_id=$1,lease_until=clock_timestamp()+interval '30 seconds'
 WHERE id=(SELECT id FROM account_recovery_intake WHERE username IS NOT NULL AND expires_at>clock_timestamp()
 AND (state='queued' OR state='leased' AND lease_until<=clock_timestamp()) ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
 RETURNING id::text,username`, j.lease).Scan(&j.id, &j.username)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, safeError(err)
	}
	identifier := j.username
	var uid string
	err = s.pool.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1`, string(identifier)).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, s.finishRecoveryJob(ctx, s.pool, j)
	}
	if err != nil {
		return true, safeError(err)
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	lease, err := accountstate.AcquirePassword(work, s.pool, uid)
	if err != nil {
		return true, safeError(err)
	}
	defer lease.Close()
	var before accountstate.State
	var policy personpassword.Policy
	var email string
	var blocked bool
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		before, email, err = s.recoveryPerson(ctx, tx, uid)
		if err != nil {
			return err
		}
		// A group turns Forgot password off for this person: they get a
		// notice instead of a link, and LDAP and the password rules don't
		// matter.
		if blocked, err = resetBlocked(ctx, tx, uid); err != nil || blocked {
			return err
		}
		policy, err = personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if !policy.Ready() {
			return denied("temporarily_unavailable")
		}
		return nil
	})
	if err != nil {
		var invalid *Error
		if errors.As(err, &invalid) {
			return true, s.finishRecoveryLease(work, lease, j)
		}
		return true, safeError(err)
	}
	if blocked {
		return true, s.refuseRecovery(work, lease, j, uid, before, email)
	}
	check, stop := context.WithTimeout(work, 5*time.Second)
	err = s.enrollmentDirectory.CheckEnrollmentTarget(check, string(identifier), policy)
	if err == nil {
		err = check.Err()
	}
	stop()
	if err != nil {
		return true, s.finishRecoveryLease(work, lease, j)
	}
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		after, address, err := s.recoveryPerson(ctx, tx, uid)
		if err != nil {
			return err
		}
		current, err := personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if !sameRecoverySecurity(before, after) || address != email || current.Revision != policy.Revision || !current.Ready() {
			return denied("state_changed")
		}
		if err = expireResetContinuation(ctx, tx, uid); err != nil {
			return err
		}
		live, err := liveRecovery(ctx, tx, uid)
		if err != nil {
			return err
		}
		if err = s.finishRecoveryJob(ctx, tx, j); err != nil {
			return err
		}
		if live {
			return nil
		}
		var workflow string
		var expires time.Time
		err = tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,previous_email,expires_at)
 VALUES($1,'recovery',$2,$3,$4,$5,$6,clock_timestamp()+make_interval(mins=>$7)) RETURNING id::text,expires_at`, uid, after.EmailVersion, after.CredentialVersion, after.RecoveryVersion, after.LifecycleVersion, email, recoveryLinkMinutes).Scan(&workflow, &expires)
		if err != nil {
			return err
		}
		proof, err := secret()
		if err != nil {
			return err
		}
		var tokenID string
		err = tx.QueryRow(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,authentication_version,lifecycle_version,sign_in_revision,expires_at)
 VALUES($1,$2,$3,'recovery',$4,$5,$6,$7,$8,$9,$10) RETURNING id::text`, digest(string(proof)), uid, workflow, after.EmailVersion, after.CredentialVersion, after.RecoveryVersion, after.AuthenticationVersion, after.LifecycleVersion, after.SignInRevision, expires).Scan(&tokenID)
		if err != nil {
			return err
		}
		if err = s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: workflow, TokenID: tokenID, Purpose: "recovery", ExpiresAt: expires}, email, proof); err != nil {
			return err
		}
		return s.event(ctx, tx, "account_recovery.issued", uid, "", map[string]string{"workflow_id": workflow})
	})
	if err != nil {
		var invalid *Error
		if errors.As(err, &invalid) {
			return true, s.finishRecoveryLease(work, lease, j)
		}
		return true, safeError(err)
	}
	return true, nil
}

// liveRecovery reports whether the person already has what another link
// would give them: a link from Forgot password that still works, or the
// reset that opening one started. While they do, asking again sends nothing,
// so a person gets one email for as long as a link lasts, however often
// anyone asks.
//
// The limit is tied to the link and not to the clock on purpose. A count per
// hour or day can be used up while no link works any more, and whoever used
// it up has then turned Forgot password off for that person. This way the
// person always either has a working link or gets one by asking.
//
// A link whose email failed counts too: one sent straight after it would
// fail the same way.
func liveRecovery(ctx context.Context, tx pgx.Tx, uid string) (bool, error) {
	var opened bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_workflows WHERE user_id=$1 AND purpose='recovery'
		AND state='ready' AND ended_at IS NULL AND expires_at>clock_timestamp())`, uid).Scan(&opened); err != nil || opened {
		return opened, err
	}
	rows, err := tx.Query(ctx, `SELECT token_hash FROM account_tokens WHERE user_id=$1 AND purpose='recovery'
		AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()`, uid)
	if err != nil {
		return false, err
	}
	unused, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return false, err
	}
	// TokenUser decides what works, as it does when the link is opened: an
	// unused link stops working when the account changes, for one.
	for _, hash := range unused {
		if _, err = accountstate.TokenUser(ctx, tx, hash, "recovery"); err == nil {
			return true, nil
		} else if !errors.Is(err, accountstate.ErrInvalidAuthority) {
			return false, err
		}
	}
	return false, nil
}

// leaseDB permits finishing a no-op without checking out a second connection.
type recoveryDB interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func (s *Service) finishRecoveryLease(ctx context.Context, lease *accountstate.Lease, j recoveryJob) error {
	return safeError(lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error { return s.finishRecoveryJob(ctx, tx, j) }))
}
func (s *Service) finishRecoveryJob(ctx context.Context, db recoveryDB, j recoveryJob) error {
	tag, err := db.Exec(ctx, `UPDATE account_recovery_intake SET state='completed',username=NULL,lease_id=NULL,lease_until=NULL
 WHERE id=$1 AND state='leased' AND lease_id=$2 AND lease_until>clock_timestamp() AND expires_at>clock_timestamp()`, j.id, j.lease)
	if err == nil && tag.RowsAffected() != 1 {
		return denied("state_changed")
	}
	return safeError(err)
}

func sameRecoverySecurity(a, b accountstate.State) bool {
	return a.EmailVersion == b.EmailVersion && a.CredentialVersion == b.CredentialVersion && a.RecoveryVersion == b.RecoveryVersion && a.LifecycleVersion == b.LifecycleVersion
}
func (s *Service) recoveryPerson(ctx context.Context, tx pgx.Tx, uid string) (accountstate.State, string, error) {
	state, email, err := s.enrollmentPerson(ctx, tx, uid)
	if err == nil && (state.VerifiedEmailVersion == nil || *state.VerifiedEmailVersion != state.EmailVersion) {
		err = denied("proof_invalid_or_expired")
	}
	return state, email, err
}

func (s *Service) RedeemRecoveryProof(ctx context.Context, pre p.Secret, request p.LimitedProof) (*p.ResetCredential, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if !s.recovery {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, pre, []p.Family{p.PreauthenticationFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(pre, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidSecret(string(request.Token)) {
		return nil, denied("proof_invalid_or_expired")
	}
	if err := s.admit(ctx, "preauth", request.BrowserContext.ClientIP); err != nil {
		return nil, err
	}
	issued, err := secret()
	if err != nil {
		return nil, err
	}
	var expires time.Time
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		uid, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), "recovery")
		if errors.Is(err, accountstate.ErrInvalidAuthority) {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if err = accountstate.LockUsers(ctx, tx, uid); err != nil {
			return err
		}
		state, _, err := s.recoveryPerson(ctx, tx, uid)
		if err != nil {
			return err
		}
		// An expired limited continuation may be closed; a usable one is never
		// displaced by another link, anonymous request or delayed message.
		if err = expireResetContinuation(ctx, tx, uid); err != nil {
			return err
		}
		var active bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_workflows WHERE user_id=$1 AND purpose='recovery' AND state='ready' AND ended_at IS NULL AND expires_at>clock_timestamp())`, uid).Scan(&active); err != nil {
			return err
		}
		if active {
			return denied("proof_invalid_or_expired")
		}
		var workflow string
		if err = tx.QueryRow(ctx, `SELECT workflow_id::text FROM account_tokens WHERE token_hash=$1 AND purpose='recovery'`, digest(string(request.Token))).Scan(&workflow); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_workflows WHERE id=$1 FOR UPDATE`, workflow); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_tokens WHERE token_hash=$1 FOR UPDATE`, digest(string(request.Token))); err != nil {
			return err
		}
		if owner, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), "recovery"); errors.Is(err, accountstate.ErrInvalidAuthority) || err == nil && owner != uid {
			return denied("proof_invalid_or_expired")
		} else if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND family='preauthentication'
 AND revoked_at IS NULL AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() AND sign_in_revision=$2`, digest(string(pre)), s.revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied("authentication_required")
		}
		if _, err = tx.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1`, digest(string(request.Token))); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE user_id=$1 AND purpose='recovery' AND id<>$2 AND ended_at IS NULL`, uid, workflow); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='ready',mailbox_confirmed_at=clock_timestamp() WHERE id=$1`, workflow); err != nil {
			return err
		}
		// Erase unsent copies of the consumed link without terminating its reset.
		if _, err = tx.Exec(ctx, `UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL WHERE workflow_id=$1 AND state<>'accepted'`, workflow); err != nil {
			return err
		}
		var sessionID string
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,workflow_id,email_version,credential_version,recovery_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
 SELECT $1,'reset',$2,id,$4,$5,$6,$7,$8,LEAST(expires_at,clock_timestamp()+interval '10 minutes'),LEAST(expires_at,clock_timestamp()+interval '10 minutes')
 FROM account_workflows WHERE id=$3 RETURNING id::text,absolute_expires_at`, digest(string(issued)), uid, workflow, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion, state.SignInRevision).Scan(&sessionID, &expires)
		if err != nil {
			return err
		}
		return s.event(ctx, tx, "account_recovery.mailbox_proved", uid, "", map[string]string{"workflow_id": workflow, "reset_session_id": sessionID})
	})
	if err != nil {
		return nil, err
	}
	return &p.ResetCredential{Family: "reset", Token: issued, CSRFToken: csrf(issued, p.ResetFamily), ExpiresAt: stamp(expires)}, nil
}

// LinkStatus reports whether a reset or welcome link still works without
// using it, so the page can explain a used or expired link straight away.
func (s *Service) LinkStatus(ctx context.Context, pre p.Secret, request p.LimitedProof) (*p.LinkStatus, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if _, err := s.Context(ctx, pre, []p.Family{p.PreauthenticationFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(pre, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	out := &p.LinkStatus{State: "invalid"}
	// Starting the page's pre-sign-in session already spent this address's
	// allowance; the check only reads, and a 256-bit token cannot be guessed.
	if !p.ValidSecret(string(request.Token)) {
		return out, nil
	}
	hash := digest(string(request.Token))
	var used, expired bool
	err := s.pool.QueryRow(ctx, `SELECT token.purpose,token.consumed_at IS NOT NULL,
		token.expires_at<=clock_timestamp() OR workflow.expires_at<=clock_timestamp()
		FROM account_tokens token JOIN account_workflows workflow ON workflow.id=token.workflow_id
		WHERE token.token_hash=$1 AND token.purpose IN ('recovery','enrollment')`, hash).Scan(&out.Purpose, &used, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	switch {
	case used:
		out.State = "used"
	case expired:
		out.State = "expired"
	default:
		// Anything else that stops the link, such as a newer link or an
		// account change, leaves it invalid.
		if _, err = accountstate.TokenUser(ctx, s.pool, hash, out.Purpose); err == nil {
			out.State = "valid"
		} else if !errors.Is(err, accountstate.ErrInvalidAuthority) {
			return nil, err
		}
	}
	return out, nil
}

// Only expired/revoked reset permission is retired. Caller holds user exclusion.
func expireResetContinuation(ctx context.Context, tx pgx.Tx, uid string) error {
	_, err := tx.Exec(ctx, `UPDATE account_workflows w SET state='expired',ended_at=clock_timestamp()
 WHERE user_id=$1 AND purpose='recovery' AND state='ready' AND ended_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM account_sessions s WHERE s.workflow_id=w.id AND s.family='reset' AND s.revoked_at IS NULL
 AND s.idle_expires_at>clock_timestamp() AND s.absolute_expires_at>clock_timestamp())`, uid)
	return err
}

func (s *Service) limitedReset(ctx context.Context, tx pgx.Tx, token p.Secret) (actor, string, accountstate.State, error) {
	var a actor
	uid, err := accountstate.SessionUser(ctx, tx, digest(string(token)), "reset")
	if errors.Is(err, accountstate.ErrInvalidAuthority) {
		return a, "", accountstate.State{}, denied("authentication_required")
	}
	if err != nil {
		return a, "", accountstate.State{}, err
	}
	a.userID = uid
	state, _, err := s.recoveryPerson(ctx, tx, uid)
	if err != nil {
		return a, "", state, err
	}
	var workflow string
	if err = tx.QueryRow(ctx, `SELECT workflow_id::text FROM account_sessions WHERE token_hash=$1 AND family='reset'`, digest(string(token))).Scan(&workflow); err != nil {
		return a, "", state, err
	}
	if _, err = tx.Exec(ctx, `SELECT 1 FROM account_workflows WHERE id=$1 FOR UPDATE`, workflow); err != nil {
		return a, "", state, err
	}
	if err = tx.QueryRow(ctx, `SELECT id::text FROM account_sessions WHERE token_hash=$1 FOR UPDATE`, digest(string(token))).Scan(&a.sessionID); err != nil {
		return a, "", state, err
	}
	if _, err = accountstate.SessionUser(ctx, tx, digest(string(token)), "reset"); errors.Is(err, accountstate.ErrInvalidAuthority) {
		return a, "", state, denied("authentication_required")
	}
	return a, workflow, state, err
}

func (s *Service) CompleteRecovery(ctx context.Context, token p.Secret, request p.PasswordCompletion) (*p.PasswordOperation, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if s.password == nil || s.enrollmentDirectory == nil || s.mail == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{p.ResetFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(token, p.ResetFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	deadline, _ := work.Deadline()
	uid, err := accountstate.SessionUser(work, s.pool, digest(string(token)), "reset")
	if err != nil {
		return nil, denied("authentication_required")
	}
	lease, err := accountstate.AcquirePassword(work, s.pool, uid)
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	defer lease.Close()
	if err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, uid); err != nil {
			return err
		}
		if _, err := accountstate.Read(ctx, tx, uid, true); err != nil {
			return err
		}
		n, err := accountstate.FinishStale(ctx, tx, uid)
		if err != nil || n == 0 {
			return err
		}
		return s.event(ctx, tx, "person_password.unconfirmed", uid, "", nil)
	}); err != nil {
		return nil, safeError(err)
	}
	var before accountstate.State
	var policy personpassword.Policy
	var username, email string
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		_, _, before, err = s.limitedReset(ctx, tx, token)
		if err != nil {
			return err
		}
		policy, err = personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if int64(request.ExpectedPolicyRevision) != policy.Revision {
			return denied("state_changed")
		}
		if err := personpassword.Validate(string(request.NewPassword), string(request.Confirmation), policy); err != nil {
			return passwordInputError(err)
		}
		if !policy.Ready() {
			return denied("temporarily_unavailable")
		}
		return tx.QueryRow(ctx, `SELECT username,email FROM users WHERE id=$1`, uid).Scan(&username, &email)
	})
	if err != nil {
		return nil, safeError(err)
	}
	check, stop := context.WithTimeout(work, 5*time.Second)
	err = s.enrollmentDirectory.CheckEnrollmentTarget(check, username, policy)
	if err == nil {
		err = check.Err()
	}
	stop()
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	var op accountstate.PasswordOperation
	var owner actor
	var workflow string
	var ready bool
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		var after accountstate.State
		owner, workflow, after, err = s.limitedReset(ctx, tx, token)
		if err != nil {
			return err
		}
		if !sameRecoverySecurity(before, after) {
			return denied("state_changed")
		}
		current, err := personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if current.Revision != policy.Revision || !current.Ready() {
			return denied("state_changed")
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='completed',ended_at=clock_timestamp() WHERE id=$1`, workflow); err != nil {
			return err
		}
		op, err = accountstate.Claim(ctx, tx, uid, "recovery", policy.Revision, deadline)
		if errors.Is(err, accountstate.ErrOperationInProgress) {
			return denied("operation_in_progress")
		}
		if err != nil {
			return err
		}
		if err = s.event(ctx, tx, "person_password.claimed", uid, "", map[string]string{"operation_id": op.ID, "source": "recovery", "reset_session_id": owner.sessionID}); err != nil {
			return err
		}
		ready = true
		return nil
	})
	if err != nil && !ready {
		return nil, safeError(err)
	}
	outcome := accountstate.Uncertain
	if err == nil {
		outcome = accountstate.RunClaimed(ctx, lease, op, func(ctx context.Context) (accountstate.WriteOutcome, error) {
			// Recovery proof replaces the previous-password check; bytes stay transient.
			return s.password.WritePassword(ctx, username, "", string(request.NewPassword), policy)
		}, func(ctx context.Context, tx pgx.Tx, outcome accountstate.WriteOutcome) error {
			if err := s.event(ctx, tx, "person_password."+string(outcome), uid, "", map[string]string{"operation_id": op.ID, "source": "recovery", "reset_session_id": owner.sessionID}); err != nil {
				return err
			}
			if outcome == accountstate.Succeeded {
				return s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: workflow, Purpose: "recovery_completed", ExpiresAt: time.Now().Add(24 * time.Hour)}, email, "")
			}
			return nil
		})
	}
	if outcome == accountstate.Rejected || outcome == accountstate.NotSent {
		id := p.ID(op.ID)
		category := "password_policy_rejected"
		if outcome == accountstate.NotSent {
			category = "temporarily_unavailable"
		}
		return nil, &Error{Code: category, OperationID: &id}
	}
	result := passwordResult(op, outcome)
	result.Source = "recovery"
	return result, nil
}

// RunRecovery has a separately reserved pool and one worker per core. Durable
// polling, bounded leases and atomic completion tolerate restart and duplicates.
func (s *Service) RunRecovery(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.ProcessRecoveryStep(ctx)
			s.pool.Exec(ctx, `UPDATE account_recovery_intake SET state='expired',username=NULL,lease_id=NULL,lease_until=NULL WHERE username IS NOT NULL AND expires_at<=clock_timestamp()`)
			s.pool.Exec(ctx, `DELETE FROM account_recovery_intake WHERE id IN (SELECT id FROM account_recovery_intake WHERE username IS NULL AND created_at<clock_timestamp()-interval '1 day' LIMIT 100)`)
		}
	}
}
