package accounts

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
)

// emailChangeView lists the confirmations still missing: "proposed_mailbox"
// for the new address and "current_mailbox" for the old one.
func (s *Service) emailChangeView(ctx context.Context, tx pgx.Tx, userID, id string) (*p.Workflow, error) {
	out := &p.Workflow{Purpose: "email_change", RequiredProofs: []string{}}
	var expires time.Time
	var newConfirmed, oldConfirmed bool
	err := tx.QueryRow(ctx, `SELECT w.id::text,w.proposed_email,
 CASE WHEN w.ended_at IS NULL AND w.expires_at<=clock_timestamp() THEN 'expired' ELSE w.state END,w.expires_at,
 COALESCE((SELECT CASE WHEN m.state='leased' THEN 'queued' ELSE m.state END FROM account_mail_outbox m
 WHERE m.workflow_id=w.id AND m.purpose='new_mailbox' ORDER BY m.created_at DESC,m.id DESC LIMIT 1),'cancelled'),
 w.mailbox_confirmed_at IS NOT NULL,w.previous_mailbox_confirmed_at IS NOT NULL
 FROM account_workflows w WHERE w.id=$1 AND w.user_id=$2 AND w.purpose='email_change'`, id, userID).
		Scan(&out.RequestID, &out.Address, &out.State, &expires, &out.MailStatus, &newConfirmed, &oldConfirmed)
	if !newConfirmed {
		out.RequiredProofs = append(out.RequiredProofs, "proposed_mailbox")
	}
	if !oldConfirmed {
		out.RequiredProofs = append(out.RequiredProofs, "current_mailbox")
	}
	out.ExpiresAt = stamp(expires)
	out.AcceptedEmailChanged = out.State == "completed"
	if out.State == "expired" {
		out.MailStatus = "expired"
	}
	return out, err
}

func (s *Service) emailActor(ctx context.Context, tx pgx.Tx, token p.Secret) (actor, error) {
	return s.mailActor(ctx, tx, token)
}

// mailBudget admits one account email for a person: one per MailInterval,
// five an hour.
func mailBudget(ctx context.Context, tx pgx.Tx, userID string) error {
	var next *time.Time
	if err := tx.QueryRow(ctx, `SELECT max(created_at)+make_interval(secs=>$2) FROM account_mail_outbox
		WHERE user_id=$1 AND created_at>clock_timestamp()-make_interval(secs=>$2)`, userID, accountstate.MailInterval.Seconds()).Scan(&next); err != nil {
		return err
	}
	if next != nil {
		return limited(*next)
	}
	allowed, ends, err := budget(ctx, tx, "mail_user", userID, 5, 3600)
	if err != nil {
		return err
	}
	if !allowed {
		return limited(ends)
	}
	return nil
}

func (s *Service) queueEmailProof(ctx context.Context, tx pgx.Tx, a actor, state accountstate.State, workflowID, purpose, recipient string, expires time.Time) error {
	proof, err := secret()
	if err != nil {
		return err
	}
	var tokenID string
	err = tx.QueryRow(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,
 authentication_version,lifecycle_version,sign_in_revision,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id::text`,
		digest(string(proof)), a.userID, workflowID, purpose, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.AuthenticationVersion, state.LifecycleVersion, state.SignInRevision, expires).Scan(&tokenID)
	if err != nil {
		return err
	}
	template := purpose
	if purpose == "cancellation" {
		template = "email_change_notice"
	}
	return s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: a.userID, WorkflowID: workflowID, TokenID: tokenID, Purpose: template, ExpiresAt: expires}, recipient, proof)
}

func (s *Service) RequestEmailChange(ctx context.Context, token p.Secret, request p.EmailChangeRequest) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !accountmail.ValidAddress(string(request.ProposedEmail)) {
		return nil, denied("invalid_request")
	}
	before, err := s.checkCurrentPassword(ctx, token, request.CurrentPassword, request.BrowserContext.ClientIP)
	if err != nil {
		return nil, err
	}
	var out *p.Workflow
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.emailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		state, err := accountstate.Read(ctx, tx, a.userID, false)
		if err != nil {
			return err
		}
		if !sameSecurity(before, state) {
			return denied("state_changed")
		}
		var previous string
		if err = tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1`, a.userID).Scan(&previous); err != nil {
			return err
		}
		if previous == string(request.ProposedEmail) {
			return denied("invalid_request")
		}
		if err = mailBudget(ctx, tx, a.userID); err != nil {
			return err
		}
		// The user/security locks serialize every competing workflow and adapter.
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_workflows WHERE user_id=$1 AND ended_at IS NULL FOR UPDATE`, a.userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state=CASE WHEN expires_at<=clock_timestamp() THEN 'expired' ELSE 'cancelled' END,
  ended_at=clock_timestamp() WHERE user_id=$1 AND purpose='email_change' AND ended_at IS NULL`, a.userID); err != nil {
			return err
		}
		var id string
		var expires time.Time
		err = tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,proposed_email,previous_email,expires_at)
  VALUES($1,'email_change',$2,$3,$4,$5,$6,$7,clock_timestamp()+make_interval(secs=>$8)) RETURNING id::text,expires_at`, a.userID, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion, request.ProposedEmail, previous,
			accountstate.LinkLifetime.Seconds()).Scan(&id, &expires)
		if err != nil {
			return err
		}
		if err = s.queueEmailProof(ctx, tx, a, state, id, "new_mailbox", string(request.ProposedEmail), expires); err != nil {
			return err
		}
		if err = s.queueEmailProof(ctx, tx, a, state, id, "cancellation", previous, expires); err != nil {
			return err
		}
		if err = s.event(ctx, tx, "account_email.change_requested", a.userID, a.sessionID, map[string]string{"workflow_id": id}); err != nil {
			return err
		}
		out, err = s.emailChangeView(ctx, tx, a.userID, id)
		if err != nil {
			return err
		}
		return touch(ctx, tx, a.sessionID)
	})
	return out, err
}

// ownedChange locks an exact owned request and rechecks its security snapshot.
func ownedChange(ctx context.Context, tx pgx.Tx, a actor, id p.ID) (string, string, string, time.Time, error) {
	var state, previous, proposed string
	var expires time.Time
	var live bool
	err := tx.QueryRow(ctx, `SELECT w.state,COALESCE(w.previous_email,''),w.proposed_email,w.expires_at,
 w.ended_at IS NULL AND w.expires_at>clock_timestamp() AND w.email_version=s.email_version
 AND w.credential_version=s.credential_version AND w.recovery_version=s.recovery_version AND w.lifecycle_version=s.lifecycle_version
 FROM account_workflows w JOIN account_security_state s ON s.user_id=w.user_id
 WHERE w.id=$1 AND w.user_id=$2 AND w.purpose='email_change' FOR UPDATE OF w`, id, a.userID).Scan(&state, &previous, &proposed, &expires, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		err = denied("proof_invalid_or_expired")
	}
	if err == nil && !live {
		err = denied("state_changed")
	}
	return state, previous, proposed, expires, err
}

func (s *Service) ResendEmailChange(ctx context.Context, token p.Secret, id p.ID, request p.EmptyMutation) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidID(string(id)) {
		return nil, denied("invalid_request")
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.emailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		status, _, proposed, expires, err := ownedChange(ctx, tx, a, id)
		if err != nil {
			return err
		}
		if status != "pending" {
			return denied("state_changed")
		}
		if err = mailBudget(ctx, tx, a.userID); err != nil {
			return err
		}
		state, err := accountstate.Read(ctx, tx, a.userID, false)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE workflow_id=$1 AND purpose='new_mailbox' AND consumed_at IS NULL AND revoked_at IS NULL`, id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none' WHERE workflow_id=$1 AND purpose='new_mailbox' AND state<>'accepted'`, id); err != nil {
			return err
		}
		if err = s.queueEmailProof(ctx, tx, a, state, string(id), "new_mailbox", proposed, expires); err != nil {
			return err
		}
		if err = s.event(ctx, tx, "account_email.change_resent", a.userID, a.sessionID, map[string]string{"workflow_id": string(id)}); err != nil {
			return err
		}
		out, err = s.emailChangeView(ctx, tx, a.userID, string(id))
		return err
	})
	return out, err
}

func cancelChange(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE id=$1`, id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE workflow_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, id)
	return err
}

func (s *Service) CancelEmailChange(ctx context.Context, token p.Secret, id p.ID, request p.EmptyMutation) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidID(string(id)) {
		return nil, denied("invalid_request")
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.emailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		if _, _, _, _, err = ownedChange(ctx, tx, a, id); err != nil {
			return err
		}
		if err = cancelChange(ctx, tx, string(id)); err != nil {
			return err
		}
		if err = s.event(ctx, tx, "account_email.change_cancelled", a.userID, a.sessionID, map[string]string{"workflow_id": string(id)}); err != nil {
			return err
		}
		out, err = s.emailChangeView(ctx, tx, a.userID, string(id))
		return err
	})
	return out, err
}

// ActivateEmailChange saves a change that both the old and the new address
// have confirmed. The password was checked when the change was requested.
func (s *Service) ActivateEmailChange(ctx context.Context, token p.Secret, id p.ID, request p.EmptyMutation) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidID(string(id)) {
		return nil, denied("invalid_request")
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.emailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		status, previous, proposed, _, err := ownedChange(ctx, tx, a, id)
		if err != nil {
			return err
		}
		var confirmed bool
		if err = tx.QueryRow(ctx, `SELECT mailbox_confirmed_at IS NOT NULL AND previous_mailbox_confirmed_at IS NOT NULL FROM account_workflows WHERE id=$1`, id).Scan(&confirmed); err != nil {
			return err
		}
		if status != "ready" || !confirmed {
			return denied("state_changed")
		}
		// Close first: the email trigger invalidates every other live workflow.
		completed, err := tx.Exec(ctx, `UPDATE account_workflows SET state='completed',ended_at=clock_timestamp() WHERE id=$1 AND state='ready' AND expires_at>clock_timestamp()`, id)
		if err != nil {
			return err
		}
		if completed.RowsAffected() != 1 {
			return denied("state_changed")
		}
		if _, err = tx.Exec(ctx, `UPDATE users SET email=$2,revision=revision+1,updated_at=clock_timestamp() WHERE id=$1`, a.userID, proposed); err != nil {
			return err
		}
		// Refusing rolls the whole change back, so the old address stays.
		if err = confirmEmail(ctx, tx, a.userID); err != nil {
			return err
		}
		var version int64
		if err = tx.QueryRow(ctx, `SELECT email_version FROM account_security_state WHERE user_id=$1`, a.userID).Scan(&version); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, a.userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE web_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, a.userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_oidc_attempts SET revoked_at=clock_timestamp() WHERE user_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, a.userID); err != nil {
			return err
		}
		for _, notice := range []struct{ purpose, recipient string }{{"email_change_completed_old", previous}, {"email_change_completed_new", proposed}} {
			if err = s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: a.userID, WorkflowID: string(id), Purpose: notice.purpose, ExpiresAt: time.Now().Add(accountstate.LinkLifetime)}, notice.recipient, ""); err != nil {
				return err
			}
		}
		if err = s.event(ctx, tx, "account_email.change_activated", a.userID, a.sessionID, map[string]string{"workflow_id": string(id), "email_version": strconv.FormatInt(version, 10)}); err != nil {
			return err
		}
		out, err = s.emailChangeView(ctx, tx, a.userID, string(id))
		return err
	})
	return out, err
}

// ConfirmEmailFromLink records that the old address approves the change.
// Like cancellation, the link proves only control of that mailbox; it never
// signs anyone in.
func (s *Service) ConfirmEmailFromLink(ctx context.Context, preauth p.Secret, request p.LimitedProof) error {
	return s.previousAddressDecision(ctx, preauth, request, true)
}

// CancelEmailFromLink lets the old address stop the exact request.
func (s *Service) CancelEmailFromLink(ctx context.Context, preauth p.Secret, request p.LimitedProof) error {
	return s.previousAddressDecision(ctx, preauth, request, false)
}

func (s *Service) previousAddressDecision(ctx context.Context, preauth p.Secret, request p.LimitedProof, confirm bool) error {
	if !p.Valid(request) {
		return denied("invalid_request")
	}
	if _, err := s.Context(ctx, preauth, []p.Family{p.PreauthenticationFamily}); err != nil {
		return err
	}
	if err := s.browser(preauth, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return err
	}
	return s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var userID, id string
		err := tx.QueryRow(ctx, `SELECT user_id::text,workflow_id::text FROM account_tokens WHERE token_hash=$1 AND purpose='cancellation'`, digest(string(request.Token))).Scan(&userID, &id)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if err = accountstate.LockUsers(ctx, tx, userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, userID); err != nil {
			return err
		}
		if _, err = accountstate.Read(ctx, tx, userID, true); err != nil {
			return err
		}
		if _, _, _, _, err = ownedChange(ctx, tx, actor{userID: userID}, p.ID(id)); err != nil {
			return err
		}
		var valid bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_sessions WHERE token_hash=$1 AND family='preauthentication'
  AND revoked_at IS NULL AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp()
  AND sign_in_revision=$2 AND sign_in_revision=(SELECT revision FROM account_sign_in_state WHERE method=$3))`, digest(string(preauth)), s.revision, s.method).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return denied("authentication_required")
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_tokens WHERE token_hash=$1 FOR UPDATE`, digest(string(request.Token))); err != nil {
			return err
		}
		owner, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), "cancellation")
		if errors.Is(err, accountstate.ErrInvalidAuthority) || err == nil && owner != userID {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1`, digest(string(request.Token))); err != nil {
			return err
		}
		if !confirm {
			// The workflow trigger audits the ended request.
			return cancelChange(ctx, tx, id)
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET previous_mailbox_confirmed_at=clock_timestamp() WHERE id=$1`, id); err != nil {
			return err
		}
		return s.event(ctx, tx, "account_email.previous_address_confirmed", userID, "", map[string]string{"workflow_id": id})
	})
}
