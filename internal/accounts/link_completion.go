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

// linkCompletion is what setting a password from an enrollment link and from
// a reset link differ in; the rest of completeFromLink is the same for both.
type linkCompletion struct {
	family     p.Family
	session    string // the account_sessions family
	source     string // the claim's and the result's source
	sessionKey string // names the link's session in history
	needsMail  bool
	limited    func(*Service, context.Context, pgx.Tx, p.Secret) (actor, string, accountstate.State, error)
	same       func(before, after accountstate.State) bool
	// succeeded runs in the transaction that records a successful write.
	succeeded func(s *Service, ctx context.Context, tx pgx.Tx, uid, workflow, email string) error
}

var enrollmentCompletion = linkCompletion{
	family: p.EnrollmentFamily, session: "enrollment", source: "enrollment", sessionKey: "enrollment_session_id",
	limited: (*Service).limitedEnrollment, same: sameSecurity,
}

var recoveryCompletion = linkCompletion{
	family: p.ResetFamily, session: "reset", source: "recovery", sessionKey: "reset_session_id", needsMail: true,
	limited: (*Service).limitedReset, same: sameRecoverySecurity,
	succeeded: func(s *Service, ctx context.Context, tx pgx.Tx, uid, workflow, email string) error {
		return s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: workflow,
			Purpose: "recovery_completed", ExpiresAt: time.Now().Add(accountstate.LinkLifetime)}, email, "")
	},
}

// completeFromLink sets a password with a link's session in place of the
// current password. Under the person's password lease it finishes stale
// writes, checks the request against the password rules, checks the
// directory entry, then claims the write and rechecks that nothing about the
// person, the link or the rules changed meanwhile. The password bytes are
// never stored.
func (s *Service) completeFromLink(ctx context.Context, token p.Secret, request p.PasswordCompletion, c linkCompletion) (*p.PasswordOperation, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if s.enrollmentDirectory == nil || s.password == nil || c.needsMail && s.mail == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{c.family}); err != nil {
		return nil, err
	}
	if err := s.browser(token, c.family, request.BrowserContext); err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	deadline, _ := work.Deadline()
	uid, err := accountstate.SessionUser(work, s.pool, digest(string(token)), c.session)
	if err != nil {
		return nil, denied("authentication_required")
	}
	lease, err := accountstate.AcquirePassword(work, s.pool, uid)
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	defer lease.Close()
	// Reaper state commits independently of a refused new operation.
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
		_, _, before, err = c.limited(s, ctx, tx, token)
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
	check, stop := context.WithTimeout(work, accountstate.DirectoryCheckBudget)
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
		owner, workflow, after, err = c.limited(s, ctx, tx, token)
		if err != nil {
			return err
		}
		if !c.same(before, after) {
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
		op, err = accountstate.Claim(ctx, tx, uid, c.source, policy.Revision, deadline)
		if errors.Is(err, accountstate.ErrOperationInProgress) {
			return denied("operation_in_progress")
		}
		if err != nil {
			return err
		}
		if err = s.event(ctx, tx, "person_password.claimed", uid, "", map[string]string{"operation_id": op.ID, "source": c.source, c.sessionKey: owner.sessionID}); err != nil {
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
			return s.password.WritePassword(ctx, username, "", string(request.NewPassword), policy)
		}, func(ctx context.Context, tx pgx.Tx, outcome accountstate.WriteOutcome) error {
			if err := s.event(ctx, tx, "person_password."+string(outcome), uid, "", map[string]string{"operation_id": op.ID, "source": c.source, c.sessionKey: owner.sessionID}); err != nil {
				return err
			}
			if outcome == accountstate.Succeeded && c.succeeded != nil {
				return c.succeeded(s, ctx, tx, uid, workflow, email)
			}
			return nil
		})
	}
	if outcome == accountstate.Rejected || outcome == accountstate.NotSent {
		id := p.ID(op.ID)
		refused := &Error{Code: "password_policy_rejected", OperationID: &id}
		if outcome == accountstate.NotSent {
			refused.Code = "temporarily_unavailable"
		}
		// The directory refused this password, as one used before, and left
		// the old one in place: the link lets the person choose another.
		if outcome == accountstate.Rejected {
			refused.Resumed = s.resumeLink(work, lease, workflow, c)
		}
		return nil, refused
	}
	result := passwordResult(op, outcome)
	result.Source = c.source
	return result, nil
}

// resumeLink opens a link's workflow again after the directory refused the
// password set with it, with a new session for the browser in place of the
// one claiming the write ended. The workflow still ends when it would have,
// and only the browser that holds the session gets one. Nil when the link
// ended meanwhile or the session can't be made: the link is then used up.
func (s *Service) resumeLink(ctx context.Context, lease *accountstate.Lease, workflow string, c linkCompletion) *p.ResetCredential {
	issued, err := secret()
	if err != nil {
		return nil
	}
	var expires time.Time
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE account_workflows workflow SET state='ready',ended_at=NULL,email_version=security.email_version,
			credential_version=security.credential_version,recovery_version=security.recovery_version,lifecycle_version=security.lifecycle_version
			FROM account_security_state security WHERE workflow.id=$1 AND security.user_id=workflow.user_id
			AND workflow.state='completed' AND workflow.expires_at>clock_timestamp()`, workflow)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errors.New("the link ended")
		}
		return tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,workflow_id,email_version,credential_version,recovery_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
			SELECT $1,$2,workflow.user_id,workflow.id,workflow.email_version,workflow.credential_version,workflow.recovery_version,workflow.lifecycle_version,
				(SELECT revision FROM account_sign_in_state),LEAST(workflow.expires_at,clock_timestamp()+make_interval(secs=>$4)),LEAST(workflow.expires_at,clock_timestamp()+make_interval(secs=>$4))
			FROM account_workflows workflow WHERE workflow.id=$3 RETURNING absolute_expires_at`, digest(string(issued)), c.session, workflow,
			accountstate.StepLifetime.Seconds()).Scan(&expires)
	})
	if err != nil {
		return nil
	}
	return &p.ResetCredential{Family: c.session, Token: issued, CSRFToken: csrf(issued, c.family), ExpiresAt: stamp(expires)}
}
