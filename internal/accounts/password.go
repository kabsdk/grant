package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/personpassword"
)

type NativePasswordWriter interface {
	ObservePolicy(context.Context, personpassword.Policy) error
	VerifyCurrent(context.Context, string, string, personpassword.Policy) error
	WritePassword(context.Context, string, string, string, personpassword.Policy) (accountstate.WriteOutcome, error)
}

func (s *Service) ConfigurePassword(writer NativePasswordWriter) error {
	if writer == nil {
		return denied("mode_disabled")
	}
	s.password = writer
	return nil
}

func (s *Service) ChangePassword(ctx context.Context, token p.Secret, request p.PasswordChange) (*p.PasswordOperation, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if s.password == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{p.AccountFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !personpassword.ValidCurrent(string(request.CurrentPassword)) {
		return nil, denied("authentication_failed")
	}
	if err := s.admit(ctx, "fresh", request.BrowserContext.ClientIP); err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	deadline, _ := work.Deadline()
	uid, err := accountstate.SessionUser(work, s.pool, digest(string(token)), "account")
	if err != nil {
		return nil, denied("authentication_required")
	}
	lease, err := accountstate.AcquirePassword(work, s.pool, uid)
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	defer lease.Close()
	// Writes that never reported back are recorded as unconfirmed first, in
	// their own commit, so they don't block this one.
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		n, err := accountstate.FinishStale(ctx, tx, a.userID)
		if err != nil || n == 0 {
			return err
		}
		return s.event(ctx, tx, "person_password.unconfirmed", a.userID, a.sessionID, nil)
	})
	if err != nil {
		return nil, safeError(err)
	}
	var before accountstate.State
	var policy personpassword.Policy
	var username string
	var owner actor
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		owner, err = s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		before, err = accountstate.Read(ctx, tx, uid, false)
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
		if err = personpassword.Validate(string(request.NewPassword), string(request.Confirmation), policy); err != nil {
			return passwordInputError(err)
		}
		if !policy.Ready() {
			return denied("temporarily_unavailable")
		}
		var blocked, locked bool
		if err = tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1`, uid).Scan(&username); err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND state='claimed'),
		 EXISTS(SELECT 1 FROM login_throttles WHERE identifier_hash=$2 AND locked_until>clock_timestamp())`, uid, throttleKey(username)).Scan(&blocked, &locked); err != nil {
			return err
		}
		if blocked {
			return denied("operation_in_progress")
		}
		if locked {
			return denied("authentication_failed")
		}
		return nil
	})
	if err != nil {
		return nil, safeError(err)
	}
	verifyCtx, stop := context.WithTimeout(work, 5*time.Second)
	err = s.password.VerifyCurrent(verifyCtx, username, string(request.CurrentPassword), policy)
	if err == nil {
		err = verifyCtx.Err()
	}
	stop()
	if err != nil {
		if errors.Is(err, personpassword.ErrCurrent) {
			lease.Close()
			if err = s.failedLogin(work, throttleKey(username), "password_check", request.BrowserContext.ClientIP); err != nil {
				return nil, err
			}
			return nil, denied("authentication_failed")
		}
		if errors.Is(err, personpassword.ErrDrift) {
			_ = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE person_password_policy SET projection_status='failed' WHERE revision=$1`, policy.Revision)
				if err != nil {
					return err
				}
				return s.event(ctx, tx, "person_password_policy.failed", uid, owner.sessionID, nil)
			})
		}
		return nil, denied("temporarily_unavailable")
	}
	var op accountstate.PasswordOperation
	var ready bool
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		after, err := accountstate.Read(ctx, tx, uid, false)
		if err != nil {
			return err
		}
		current, err := personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if !sameSecurity(before, after) || current.Revision != policy.Revision || !current.Ready() {
			return denied("state_changed")
		}
		op, err = accountstate.Claim(ctx, tx, a.userID, "change", policy.Revision, deadline)
		if errors.Is(err, accountstate.ErrOperationInProgress) {
			return denied("operation_in_progress")
		}
		if err != nil {
			return err
		}
		if err = s.event(ctx, tx, "person_password.claimed", a.userID, a.sessionID, map[string]string{"operation_id": op.ID}); err != nil {
			return err
		}
		ready = true
		return nil
	})
	if err != nil {
		if ready {
			return passwordResult(op, accountstate.Uncertain), nil
		}
		return nil, safeError(err)
	}
	outcome := accountstate.RunClaimed(ctx, lease, op, func(ctx context.Context) (accountstate.WriteOutcome, error) {
		return s.password.WritePassword(ctx, username, string(request.CurrentPassword), string(request.NewPassword), policy)
	}, func(ctx context.Context, tx pgx.Tx, outcome accountstate.WriteOutcome) error {
		if err := s.event(ctx, tx, "person_password."+string(outcome), uid, owner.sessionID, map[string]string{"operation_id": op.ID}); err != nil {
			return err
		}
		// The notice is queued in the transaction that records the result, so
		// it exists only if the change is recorded as made: a refused, unsent
		// or unconfirmed write, or a failure to record it, queues nothing.
		if outcome == accountstate.Succeeded {
			return s.queuePasswordChanged(ctx, tx, uid)
		}
		return nil
	})
	if outcome == accountstate.Rejected || outcome == accountstate.NotSent {
		id := p.ID(op.ID)
		code := "password_policy_rejected"
		if outcome == accountstate.NotSent {
			code = "temporarily_unavailable"
		}
		return nil, &Error{Code: code, OperationID: &id}
	}
	return passwordResult(op, outcome), nil
}

// queuePasswordChanged emails "Your Grant password was changed" to the
// person's confirmed address, as a reset sends "was reset". Someone who has a
// signed-in browser and the current password can change it, and the notice
// is how the person finds out. An unconfirmed address may not be theirs, so
// without a confirmed one nothing is sent.
//
// Mail always belongs to a workflow that the worker rechecks before sending.
// The change has none, so it gets a completed password_change workflow
// recording the address; the message holds neither password.
func (s *Service) queuePasswordChanged(ctx context.Context, tx pgx.Tx, uid string) error {
	if s.mail == nil {
		return nil
	}
	var email string
	var confirmed bool
	if err := tx.QueryRow(ctx, `SELECT u.email,COALESCE(s.verified_email_version=s.email_version,false)
	 FROM users u JOIN account_security_state s ON s.user_id=u.id WHERE u.id=$1`, uid).Scan(&email, &confirmed); err != nil {
		return err
	}
	// Enqueue refuses an address the relay can't take, which would undo the
	// recorded change; such an address can't get the notice either way.
	if !confirmed || !accountmail.ValidAddress(email) {
		return nil
	}
	var workflow string
	var expires time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,state,email_version,credential_version,recovery_version,lifecycle_version,previous_email,expires_at,ended_at)
	 SELECT user_id,'password_change','completed',email_version,credential_version,recovery_version,lifecycle_version,$2,clock_timestamp()+make_interval(secs=>$3),clock_timestamp()
	 FROM account_security_state WHERE user_id=$1 RETURNING id::text,expires_at`, uid, email, accountstate.LinkLifetime.Seconds()).Scan(&workflow, &expires); err != nil {
		return err
	}
	return s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: workflow, Purpose: "password_changed", ExpiresAt: expires}, email, "")
}

func passwordResult(op accountstate.PasswordOperation, outcome accountstate.WriteOutcome) *p.PasswordOperation {
	finished := stamp(time.Now())
	out := &p.PasswordOperation{OperationID: p.ID(op.ID), State: string(outcome), Source: "change", ClaimedAt: stamp(op.CreatedAt), FinishedAt: &finished, Failure: "none", BrowserSessionsRevoked: true}
	switch outcome {
	case accountstate.Rejected:
		out.Failure = "directory_rejected"
	case accountstate.NotSent:
		out.State = "rejected"
		out.Failure = "directory_unavailable"
	case accountstate.Uncertain:
		out.Failure = "outcome_unknown"
		out.FinishedAt = nil
	}
	return out
}

func (s *Service) OwnPasswordOperation(ctx context.Context, token p.Secret, id p.ID) (*p.PasswordOperation, error) {
	var out *p.PasswordOperation
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		if !p.ValidID(string(id)) {
			return denied("not_found")
		}
		out, err = passwordOperationView(tx.QueryRow(ctx, `SELECT id::text,state,source,created_at,completed_at,dispatched_at,COALESCE(result_category,'')
		 FROM person_password_operations WHERE id=$1 AND user_id=$2`, string(id), a.userID))
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("not_found")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Both account overview and explicit diagnostic reads use the same safe view.
// The caller's query must bind user_id to validated own-account authority.
func passwordOperationView(row pgx.Row) (*p.PasswordOperation, error) {
	var out p.PasswordOperation
	var created time.Time
	var finished, dispatched *time.Time
	if err := row.Scan(&out.OperationID, &out.State, &out.Source, &created, &finished, &dispatched, &out.Failure); err != nil {
		return nil, err
	}
	out.ClaimedAt = stamp(created)
	if finished != nil {
		v := stamp(*finished)
		out.FinishedAt = &v
	}
	out.BrowserSessionsRevoked = true
	switch out.Failure {
	case "success", "operator_resolved", "":
		out.Failure = "none"
	case "not_sent":
		out.Failure = "directory_unavailable"
	}
	if out.State == "not_sent" {
		out.State = "rejected"
	}
	if out.State == "claimed" && dispatched != nil {
		out.State = "writing"
	}
	return &out, nil
}

// LatestOwnPasswordOperation is a read-only view bound to ordinary own-account
// authority. No browser-provided identifier survives sign-out or selects a user.
func (s *Service) LatestOwnPasswordOperation(ctx context.Context, token p.Secret) (*p.PasswordOperation, error) {
	var out *p.PasswordOperation
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		out, err = passwordOperationView(tx.QueryRow(ctx, `SELECT id::text,state,source,created_at,completed_at,dispatched_at,COALESCE(result_category,'')
            FROM person_password_operations WHERE user_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, a.userID))
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("not_found")
		}
		return err
	})
	return out, err
}

func passwordInputError(err error) error {
	if errors.Is(err, personpassword.ErrTooLong) {
		return denied("password_too_long")
	}
	return denied("password_policy_rejected")
}
