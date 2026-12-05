package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
)

// A group can turn self-service password reset off for its members
// (grant_password_reset_blockers, migration 000052). For them, a mailbox is
// not enough to choose a password: Forgot password sends no link, and Grant
// emails no set-password link either. Links already sent stop working too,
// because accountstate.TokenUser and SessionUser refuse them. An
// administrator makes them a reset link to hand over instead (MakeResetLink).

// resetBlocked reports whether a group turns self-service password reset off
// for uid.
func resetBlocked(ctx context.Context, tx pgx.Tx, uid string) (bool, error) {
	var blocked bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM grant_password_reset_blockers($1))`, uid).Scan(&blocked)
	return blocked, err
}

// refuseBlocked is resetBlocked as a refusal.
func refuseBlocked(ctx context.Context, tx pgx.Tx, uid string) error {
	blocked, err := resetBlocked(ctx, tx, uid)
	if err == nil && blocked {
		err = denied("self_service_reset_off")
	}
	return err
}

// refuseRecovery answers a blocked person's Forgot password. The page they
// saw was the same as everyone's, so nobody learns from it who is blocked;
// their confirmed mailbox gets a notice without a link instead, saying which
// groups turn reset off and how they get them (the mail worker reads those
// when it sends). A person gets one in 24 hours at most: it has no link
// that could expire, so another copy would tell them nothing new.
func (s *Service) refuseRecovery(ctx context.Context, lease *accountstate.Lease, j recoveryJob, uid string, before accountstate.State, email string) error {
	err := lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		after, address, err := s.recoveryPerson(ctx, tx, uid)
		if err != nil {
			return err
		}
		if !sameRecoverySecurity(before, after) || address != email {
			return denied("state_changed")
		}
		blockers, err := accountstate.ResetBlockers(ctx, tx, uid)
		if err != nil {
			return err
		}
		if len(blockers) == 0 {
			return denied("state_changed")
		}
		allowed, _, err := budget(ctx, tx, "recovery_identifier", j.username, 1, 86400)
		if err != nil {
			return err
		}
		if err = s.finishRecoveryJob(ctx, tx, j); err != nil || !allowed {
			return err
		}
		workflow, err := s.queueNotice(ctx, tx, uid, after, email, accountmail.NoticeResetBlocked, "")
		if err != nil {
			return err
		}
		return s.event(ctx, tx, "account_recovery.refused", uid, "", map[string]string{"workflow_id": workflow, "reason": "self_service_reset_off",
			"groups": accountstate.BlockerGroupNames(blockers)})
	})
	var invalid *Error
	if errors.As(err, &invalid) {
		return s.finishRecoveryLease(ctx, lease, j)
	}
	return safeError(err)
}

// queueNotice queues a notice, an email without a link, to the person's
// address. It gets a finished workflow of its own, so that nothing that ends
// another workflow, such as using a link, cancels it.
// madeBy is the administrator a notice is about, if any.
func (s *Service) queueNotice(ctx context.Context, tx pgx.Tx, uid string, state accountstate.State, email, purpose, madeBy string) (string, error) {
	var workflow string
	var expires time.Time
	err := tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,state,email_version,credential_version,recovery_version,lifecycle_version,previous_email,made_by,expires_at,ended_at)
		VALUES($1,'notice','completed',$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,clock_timestamp()+make_interval(secs=>$8),clock_timestamp()) RETURNING id::text,expires_at`,
		uid, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion, email, madeBy, accountstate.LinkLifetime.Seconds()).Scan(&workflow, &expires)
	if err != nil {
		return "", err
	}
	err = s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: workflow, Purpose: purpose, ExpiresAt: expires}, email, "")
	if errors.Is(err, accountmail.ErrPayload) {
		return "", denied("invalid_request")
	}
	return workflow, err
}
