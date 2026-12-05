package accounts

import (
	"context"
	"errors"
	"time"

	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// ConfigureVerification is private startup wiring; the portal never gets the
// key or mail adapter. Call before serving requests.
func (s *Service) ConfigureVerification(store *accountmail.Store) error {
	if store == nil {
		return accountmail.ErrConfiguration
	}
	s.mail = store
	return nil
}

func (s *Service) mailActor(ctx context.Context, tx pgx.Tx, token p.Secret) (actor, error) {
	if s.mail == nil {
		return actor{}, denied("mode_disabled")
	}
	if !p.ValidSecret(string(token)) {
		return actor{}, denied("authentication_required")
	}
	var userID string
	err := tx.QueryRow(ctx, `SELECT user_id::text FROM account_sessions WHERE token_hash=$1 AND family='account'`, digest(string(token))).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return actor{}, denied("authentication_required")
	}
	if err != nil {
		return actor{}, err
	}
	if err = accountstate.LockUsers(ctx, tx, userID); err != nil {
		return actor{}, err
	}
	return s.own(ctx, tx, token)
}

func (s *Service) verificationView(ctx context.Context, tx pgx.Tx, userID, id string) (*p.Workflow, error) {
	out := &p.Workflow{Purpose: "current_email_verification", RequiredProofs: []string{"current_verification"}}
	var expires time.Time
	err := tx.QueryRow(ctx, `SELECT w.id::text,u.email,CASE WHEN w.ended_at IS NULL AND w.expires_at<=clock_timestamp() THEN 'expired' ELSE w.state END,
	 w.expires_at,COALESCE((SELECT CASE WHEN m.state='leased' THEN 'queued' ELSE m.state END FROM account_mail_outbox m
	 WHERE m.workflow_id=w.id ORDER BY m.created_at DESC,m.id DESC LIMIT 1),'cancelled')
	 FROM account_workflows w JOIN users u ON u.id=w.user_id WHERE w.id=$1 AND w.user_id=$2 AND w.purpose='current_verification'`, id, userID).
		Scan(&out.RequestID, &out.Address, &out.State, &expires, &out.MailStatus)
	out.ExpiresAt = stamp(expires)
	if out.State == "expired" {
		out.MailStatus = "expired"
	}
	return out, err
}

func (s *Service) GetCurrentEmailVerification(ctx context.Context, token p.Secret) (*p.Workflow, error) {
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.mailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		var id string
		err = tx.QueryRow(ctx, `SELECT w.id::text FROM account_workflows w JOIN account_security_state s ON s.user_id=w.user_id
		 WHERE w.user_id=$1 AND w.purpose='current_verification' AND w.email_version=s.email_version ORDER BY w.created_at DESC,w.id DESC LIMIT 1`, a.userID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("not_found")
		}
		if err != nil {
			return err
		}
		out, err = s.verificationView(ctx, tx, a.userID, id)
		return err
	})
	return out, err
}

// The same operation reissues an owned current-address proof. Reissue rotates
// the token, cancels unsent old mail, and retains the first workflow deadline.
func (s *Service) RequestCurrentEmailVerification(ctx context.Context, token p.Secret, request p.EmptyMutation) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.mailActor(ctx, tx, token)
		if err != nil {
			return err
		}
		state, err := accountstate.Read(ctx, tx, a.userID, false)
		if err != nil {
			return err
		}
		if state.VerifiedEmailVersion != nil {
			return denied("state_changed")
		}
		var email string
		if err = tx.QueryRow(ctx, `SELECT email FROM users WHERE id=$1`, a.userID).Scan(&email); err != nil {
			return err
		}
		if err = mailBudget(ctx, tx, a.userID); err != nil {
			return err
		}
		workflowID, err := s.issueCurrentVerification(ctx, tx, a.userID, state, email)
		if err != nil {
			return err
		}
		if err = s.event(ctx, tx, "account_email.verification_requested", a.userID, a.sessionID, map[string]string{"workflow_id": workflowID}); err != nil {
			return err
		}
		out, err = s.verificationView(ctx, tx, a.userID, workflowID)
		if err != nil {
			return err
		}
		return touch(ctx, tx, a.sessionID)
	})
	return out, err
}

// issueCurrentVerification (re)sends the link that confirms the current
// address. The caller holds the user locks and has spent the mail budget.
func (s *Service) issueCurrentVerification(ctx context.Context, tx pgx.Tx, userID string, state accountstate.State, email string) (string, error) {
	var err error
	if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='expired',ended_at=clock_timestamp()
		 WHERE user_id=$1 AND purpose='current_verification' AND ended_at IS NULL AND expires_at<=clock_timestamp()`, userID); err != nil {
		return "", err
	}
	var workflowID string
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT id::text,expires_at FROM account_workflows WHERE user_id=$1 AND purpose='current_verification' AND ended_at IS NULL FOR UPDATE`, userID).Scan(&workflowID, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,expires_at)
			 VALUES($1,'current_verification',$2,$3,$4,$5,clock_timestamp()+make_interval(secs=>$6)) RETURNING id::text,expires_at`, userID, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion,
			accountstate.LinkLifetime.Seconds()).Scan(&workflowID, &expires)
	}
	if err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE workflow_id=$1 AND revoked_at IS NULL AND consumed_at IS NULL`, workflowID); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, `UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
		 WHERE workflow_id=$1 AND state<>'accepted'`, workflowID); err != nil {
		return "", err
	}
	var proof p.Secret
	proof, err = secret()
	if err != nil {
		return "", err
	}
	var tokenID string
	err = tx.QueryRow(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,
		 authentication_version,lifecycle_version,sign_in_revision,expires_at) VALUES($1,$2,$3,'current_verification',$4,$5,$6,$7,$8,$9,$10) RETURNING id::text`,
		digest(string(proof)), userID, workflowID, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.AuthenticationVersion, state.LifecycleVersion, state.SignInRevision, expires).Scan(&tokenID)
	if err != nil {
		return "", err
	}
	b := accountmail.Binding{ID: string(p.CorrelationID()), UserID: userID, WorkflowID: workflowID, TokenID: tokenID, ExpiresAt: expires}
	if err = s.mail.Enqueue(ctx, tx, b, email, proof); errors.Is(err, accountmail.ErrPayload) {
		return "", denied("invalid_request")
	}
	if err != nil {
		return "", err
	}
	return workflowID, nil
}

// SendEmailVerification emails a person a link to confirm their current
// address after signing in; their password stays. Management calls it after
// authorizing the administrator. It refuses while the address is verified or
// a link is already waiting, so it cannot be used to flood a mailbox.
func (s *Service) SendEmailVerification(ctx context.Context, uid string) error {
	if !p.ValidID(uid) {
		return denied("invalid_request")
	}
	if s.mail == nil {
		return denied("mode_disabled")
	}
	return s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := accountstate.LockUsers(ctx, tx, uid); err != nil {
			return err
		}
		var email, status, kind string
		var protected bool
		if err := tx.QueryRow(ctx, `SELECT email,status,kind,is_break_glass FROM users WHERE id=$1 FOR UPDATE`, uid).Scan(&email, &status, &kind, &protected); err != nil {
			return denied("invalid_request")
		}
		if status != "active" || kind != "person" || protected || !accountmail.ValidAddress(email) {
			return denied("invalid_request")
		}
		state, err := accountstate.Read(ctx, tx, uid, true)
		if err != nil {
			return err
		}
		var waiting bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_tokens token JOIN account_workflows workflow ON workflow.id=token.workflow_id
			WHERE workflow.user_id=$1 AND workflow.purpose='current_verification' AND workflow.ended_at IS NULL
			AND token.consumed_at IS NULL AND token.revoked_at IS NULL AND token.expires_at>clock_timestamp())`, uid).Scan(&waiting); err != nil {
			return err
		}
		if state.VerifiedEmailVersion != nil || waiting {
			return denied("state_changed")
		}
		if err = mailBudget(ctx, tx, uid); err != nil {
			return err
		}
		workflowID, err := s.issueCurrentVerification(ctx, tx, uid, state, email)
		if err != nil {
			return err
		}
		event, err := change.NewGenericEvent("account_email.verification_requested", map[string]string{"user_id": uid, "workflow_id": workflowID, "by": "administrator"}, time.Now().UTC())
		if err != nil {
			return err
		}
		return s.recorder.Record(ctx, tx, event)
	})
}

// VerifyEmailFromLink verifies the current address as soon as its link is
// used, without signing in: holding the link proves the mailbox. It returns
// verified, used, expired or invalid; verified_reset is verified for someone
// Forgot password can then send a link to. An email-change link returns
// sign_in and stays unused, because that change is confirmed while signed in.
func (s *Service) VerifyEmailFromLink(ctx context.Context, pre p.Secret, request p.LimitedProof) (string, error) {
	if !p.Valid(request) {
		return "", denied("invalid_request")
	}
	if s.mail == nil {
		return "", denied("mode_disabled")
	}
	if _, err := s.Context(ctx, pre, []p.Family{p.PreauthenticationFamily}); err != nil {
		return "", err
	}
	if err := s.browser(pre, p.PreauthenticationFamily, request.BrowserContext); err != nil {
		return "", err
	}
	hash := digest(string(request.Token))
	outcome := "invalid"
	var userID string
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var purpose, workflowID string
		var used, expired bool
		err := tx.QueryRow(ctx, `SELECT purpose,user_id::text,workflow_id::text,consumed_at IS NOT NULL,expires_at<=clock_timestamp()
			FROM account_tokens WHERE token_hash=$1 AND purpose IN ('current_verification','new_mailbox')`, hash).
			Scan(&purpose, &userID, &workflowID, &used, &expired)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if purpose == "new_mailbox" {
			outcome = "sign_in"
			return nil
		}
		if err = accountstate.LockUsers(ctx, tx, userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_workflows WHERE id=$1 FOR UPDATE`, workflowID); err != nil {
			return err
		}
		if used {
			// Opening the link again after it worked still says verified.
			var verified bool
			if err = tx.QueryRow(ctx, `SELECT COALESCE(security.verified_email_version=token.email_version,false)
				FROM account_tokens token JOIN account_security_state security ON security.user_id=token.user_id
				WHERE token.token_hash=$1`, hash).Scan(&verified); err != nil {
				return err
			}
			outcome = "used"
			if verified {
				outcome = "verified"
			}
			return nil
		}
		if expired {
			outcome = "expired"
			return nil
		}
		if owner, err := accountstate.TokenUser(ctx, tx, hash, "current_verification"); errors.Is(err, accountstate.ErrInvalidAuthority) || err == nil && owner != userID {
			return nil
		} else if err != nil {
			return err
		}
		consumed, err := tx.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1 AND consumed_at IS NULL
			AND revoked_at IS NULL AND expires_at>clock_timestamp()`, hash)
		if err != nil || consumed.RowsAffected() != 1 {
			return err
		}
		if err = confirmEmail(ctx, tx, userID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='completed',ended_at=clock_timestamp() WHERE id=$1`, workflowID); err != nil {
			return err
		}
		outcome = "verified"
		return s.event(ctx, tx, "account_email.verified", userID, "", map[string]string{"workflow_id": workflowID, "from": "link"})
	})
	if err != nil || outcome != "verified" || !s.recovery || s.password == nil {
		return outcome, err
	}
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		blockers, err := accountstate.ResetBlockers(ctx, tx, userID)
		if err == nil && len(blockers) == 0 {
			outcome = "verified_reset"
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return outcome, nil
}

func (s *Service) RecordMailboxProof(ctx context.Context, session p.Secret, request p.EmailProof) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(session, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidSecret(string(request.Token)) {
		return nil, denied("proof_invalid_or_expired")
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.mailActor(ctx, tx, session)
		if err != nil {
			return err
		}
		var workflowID, purpose string
		err = tx.QueryRow(ctx, `SELECT workflow_id::text,purpose FROM account_tokens WHERE token_hash=$1 AND user_id=$2 AND purpose IN ('current_verification','new_mailbox')`, digest(string(request.Token)), a.userID).Scan(&workflowID, &purpose)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_workflows WHERE id=$1 FOR UPDATE`, workflowID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_tokens WHERE token_hash=$1 FOR UPDATE`, digest(string(request.Token))); err != nil {
			return err
		}
		owner, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), purpose)
		if errors.Is(err, accountstate.ErrInvalidAuthority) || err == nil && owner != a.userID {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		consumed, err := tx.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()`, digest(string(request.Token)))
		if err != nil {
			return err
		}
		if consumed.RowsAffected() != 1 {
			return denied("proof_invalid_or_expired")
		}
		if purpose == "new_mailbox" {
			if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='ready',mailbox_confirmed_at=clock_timestamp() WHERE id=$1`, workflowID); err != nil {
				return err
			}
			if err = s.event(ctx, tx, "account_email.new_mailbox_confirmed", a.userID, a.sessionID, map[string]string{"workflow_id": workflowID}); err != nil {
				return err
			}
			out, err = s.emailChangeView(ctx, tx, a.userID, workflowID)
		} else {
			if err = confirmEmail(ctx, tx, a.userID); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='completed',ended_at=clock_timestamp() WHERE id=$1`, workflowID); err != nil {
				return err
			}
			if err = s.event(ctx, tx, "account_email.verified", a.userID, a.sessionID, map[string]string{"workflow_id": workflowID}); err != nil {
				return err
			}
			out, err = s.verificationView(ctx, tx, a.userID, workflowID)
		}
		if err != nil {
			return err
		}
		return touch(ctx, tx, a.sessionID)
	})
	return out, err
}

func (s *Service) CancelCurrentEmailVerification(ctx context.Context, session p.Secret, id p.ID, request p.EmptyMutation) (*p.Workflow, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(session, p.AccountFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	if !p.ValidID(string(id)) {
		return nil, denied("proof_invalid_or_expired")
	}
	var out *p.Workflow
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.mailActor(ctx, tx, session)
		if err != nil {
			return err
		}
		var state string
		err = tx.QueryRow(ctx, `SELECT state FROM account_workflows WHERE id=$1 AND user_id=$2 AND purpose='current_verification' FOR UPDATE`, id, a.userID).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if state != "pending" {
			return denied("state_changed")
		}
		if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE id=$1`, id); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE workflow_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, id); err != nil {
			return err
		}
		if err = s.event(ctx, tx, "account_email.verification_cancelled", a.userID, a.sessionID, map[string]string{"workflow_id": string(id)}); err != nil {
			return err
		}
		out, err = s.verificationView(ctx, tx, a.userID, string(id))
		return err
	})
	return out, err
}

func (s *Service) disableWorkflows(ctx context.Context, purpose string) error {
	for {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT user_id::text FROM account_workflows WHERE purpose=$1 AND ended_at IS NULL LIMIT 100`, purpose)
		if err != nil {
			return denied("temporarily_unavailable")
		}
		var ids []string
		for rows.Next() {
			var id string
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return denied("temporarily_unavailable")
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return denied("temporarily_unavailable")
		}
		if len(ids) == 0 {
			return nil
		}
		for _, id := range ids {
			err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
				if err := accountstate.LockUsers(ctx, tx, id); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, id); err != nil {
					return err
				}
				if _, err := accountstate.Read(ctx, tx, id, true); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE user_id=$1 AND purpose=$2 AND ended_at IS NULL`, id, purpose); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE user_id=$1 AND family=$2 AND revoked_at IS NULL`, id, purpose); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL AND consumed_at IS NULL
				 AND (purpose=$2 OR $2='email_change' AND purpose IN ('new_mailbox','cancellation','fresh_email'))`, id, purpose)
				return err
			})
			if err != nil {
				return err
			}
		}
	}
}
