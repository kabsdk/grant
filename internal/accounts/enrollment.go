package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"grant/internal/accountconfig"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/personpassword"
)

type EnrollmentDirectory interface {
	CheckEnrollmentTarget(context.Context, string, personpassword.Policy) error
}

func (s *Service) ConfigureEnrollment(directory EnrollmentDirectory) error {
	if directory == nil {
		return accountconfig.ErrConfiguration
	}
	s.enrollmentDirectory = directory
	return nil
}

// NewInvitationIssuer builds a Service that only queues set-password mail. It
// starts no worker, signs nobody in and never performs startup feature
// revocation.
func NewInvitationIssuer(ctx context.Context, pool *pgxpool.Pool, c accountconfig.Config, store *accountmail.Store, directory EnrollmentDirectory, recorder change.Recorder) (*Service, error) {
	if store == nil || directory == nil {
		return nil, accountconfig.ErrConfiguration
	}
	if recorder == nil {
		recorder = change.PostgresRecorder{}
	}
	s := &Service{pool: pool, config: c, mail: store, enrollmentDirectory: directory, recorder: recorder}
	if err := pool.QueryRow(ctx, `SELECT method,revision FROM account_sign_in_state`).Scan(&s.method, &s.revision); err != nil {
		return nil, denied("temporarily_unavailable")
	}
	return s, nil
}

type Invitation struct {
	ID, Recipient, Mode string
	ExpiresAt           time.Time
}

// SendPasswordSetup emails a person a link to set a new password; using it
// also verifies their address. Management calls it after authorizing the
// administrator, so no public route reaches it. It replaces earlier links.
func (s *Service) SendPasswordSetup(ctx context.Context, uid string) error {
	_, err := s.passwordSetup(ctx, uid, "administrator")
	return err
}

func (s *Service) passwordSetup(ctx context.Context, uid, reason string) (*Invitation, error) {
	if !p.ValidID(uid) {
		return nil, denied("invalid_request")
	}
	if s.mail == nil || s.enrollmentDirectory == nil {
		return nil, denied("mode_disabled")
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	var username string
	if err := s.pool.QueryRow(work, `SELECT username FROM users WHERE id=$1`, uid).Scan(&username); err != nil {
		return nil, denied("invalid_request")
	}
	lease, err := accountstate.AcquirePassword(work, s.pool, uid)
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	defer lease.Close()
	var before accountstate.State
	var policy personpassword.Policy
	var email string
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		before, email, err = s.enrollmentPerson(ctx, tx, uid)
		if err != nil {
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
	out := &Invitation{Recipient: email, Mode: "native"}
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		after, address, err := s.enrollmentPerson(ctx, tx, uid)
		if err != nil {
			return err
		}
		current, err := personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if !sameSecurity(before, after) || address != email || current.Revision != policy.Revision || !current.Ready() {
			return denied("state_changed")
		}
		// Management refuses first and names the groups; this catches a
		// membership that changed meanwhile.
		if err = refuseBlocked(ctx, tx, uid); err != nil {
			return err
		}
		if err = mailBudget(ctx, tx, uid); err != nil {
			return err
		}
		return s.queueInvitation(ctx, tx, uid, after, email, reason, out)
	})
	if err != nil {
		return nil, safeError(err)
	}
	return out, nil
}

// QueueNewPersonInvitation participates in management's person-creation
// transaction. The new LDAP entry may not exist yet; completion still checks
// the exact directory target and effective password policy before any write.
// This method is never exposed as a public account command.
func (s *Service) QueueNewPersonInvitation(ctx context.Context, tx pgx.Tx, uid string) error {
	if s.mail == nil || s.enrollmentDirectory == nil {
		return denied("mode_disabled")
	}
	state, email, err := s.enrollmentPerson(ctx, tx, uid)
	if err != nil {
		return err
	}
	if err = refuseBlocked(ctx, tx, uid); err != nil {
		return err
	}
	return s.queueInvitation(ctx, tx, uid, state, email, "account-created", &Invitation{Recipient: email, Mode: "native"})
}

func (s *Service) queueInvitation(ctx context.Context, tx pgx.Tx, uid string, after accountstate.State, email, reason string, out *Invitation) error {
	// Replacement closes proof, limited sessions and unsent ciphertext.
	if _, err := tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE user_id=$1 AND purpose='enrollment' AND ended_at IS NULL`, uid); err != nil {
		return err
	}
	err := tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,enrollment_password_mode,expires_at)
            VALUES($1,'enrollment',$2,$3,$4,$5,$6,clock_timestamp()+interval '24 hours') RETURNING id::text,expires_at`, uid, after.EmailVersion, after.CredentialVersion, after.RecoveryVersion, after.LifecycleVersion, out.Mode).Scan(&out.ID, &out.ExpiresAt)
	if err != nil {
		return err
	}
	proof, err := secret()
	if err != nil {
		return err
	}
	var tokenID string
	err = tx.QueryRow(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,authentication_version,lifecycle_version,sign_in_revision,expires_at)
            VALUES($1,$2,$3,'enrollment',$4,$5,$6,$7,$8,$9,$10) RETURNING id::text`, digest(string(proof)), uid, out.ID, after.EmailVersion, after.CredentialVersion, after.RecoveryVersion, after.AuthenticationVersion, after.LifecycleVersion, after.SignInRevision, out.ExpiresAt).Scan(&tokenID)
	if err != nil {
		return err
	}
	err = s.mail.Enqueue(ctx, tx, accountmail.Binding{ID: string(p.CorrelationID()), UserID: uid, WorkflowID: out.ID, TokenID: tokenID, Purpose: "enrollment", ExpiresAt: out.ExpiresAt}, email, proof)
	if errors.Is(err, accountmail.ErrPayload) {
		return denied("invalid_request")
	}
	if err != nil {
		return err
	}
	event, err := change.NewGenericEvent("account_enrollment.invited", map[string]string{"user_id": uid, "workflow_id": out.ID, "reason": reason, "password_mode": out.Mode}, time.Now().UTC())
	if err != nil {
		return err
	}
	return s.recorder.Record(ctx, tx, event)
}

// Call under shared exclusion, user row then security row. Privileged real
// people are eligible; rights and configured normal sign-in are irrelevant.
func (s *Service) enrollmentPerson(ctx context.Context, tx pgx.Tx, uid string) (accountstate.State, string, error) {
	return s.enrollmentTarget(ctx, tx, uid, true)
}

// enrollmentTarget is enrollmentPerson for a link of either delivery. A link
// an administrator hands over doesn't travel by email, so the person needs no
// usable address for it.
func (s *Service) enrollmentTarget(ctx context.Context, tx pgx.Tx, uid string, needsAddress bool) (accountstate.State, string, error) {
	var email, status, kind, username string
	var protected bool
	err := tx.QueryRow(ctx, `SELECT email,status,kind,is_break_glass,username FROM users WHERE id=$1 FOR UPDATE`, uid).Scan(&email, &status, &kind, &protected, &username)
	if err != nil {
		return accountstate.State{}, "", err
	}
	state, err := accountstate.Read(ctx, tx, uid, true)
	if err != nil {
		return state, "", err
	}
	if status != "active" || kind != "person" || protected || username == "administrator" || needsAddress && !accountmail.ValidAddress(email) {
		return state, "", denied("invalid_request")
	}
	var blocked bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$1 AND state='claimed')`, uid).Scan(&blocked); err != nil {
		return state, "", err
	}
	if blocked {
		return state, "", denied("operation_in_progress")
	}
	return state, email, nil
}

func (s *Service) RedeemEnrollmentProof(ctx context.Context, pre p.Secret, request p.LimitedProof) (*p.EnrollmentCredential, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if s.mail == nil || s.enrollmentDirectory == nil {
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
		uid, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), "enrollment")
		if errors.Is(err, accountstate.ErrInvalidAuthority) {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		if err = accountstate.LockUsers(ctx, tx, uid); err != nil {
			return err
		}
		var workflowID, mode, delivery string
		err = tx.QueryRow(ctx, `SELECT token.workflow_id::text,workflow.delivery FROM account_tokens token JOIN account_workflows workflow ON workflow.id=token.workflow_id
			WHERE token.token_hash=$1 AND token.purpose='enrollment'`, digest(string(request.Token))).Scan(&workflowID, &delivery)
		if err != nil {
			return err
		}
		handed := delivery == "handed"
		state, _, err := s.enrollmentTarget(ctx, tx, uid, !handed)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT enrollment_password_mode FROM account_workflows WHERE id=$1 FOR UPDATE`, workflowID).Scan(&mode); err != nil {
			return err
		}
		if mode != "native" {
			return denied("mode_disabled")
		}
		if _, err = tx.Exec(ctx, `SELECT 1 FROM account_tokens WHERE token_hash=$1 FOR UPDATE`, digest(string(request.Token))); err != nil {
			return err
		}
		owner, err := accountstate.TokenUser(ctx, tx, digest(string(request.Token)), "enrollment")
		if errors.Is(err, accountstate.ErrInvalidAuthority) || err == nil && owner != uid {
			return denied("proof_invalid_or_expired")
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND family='preauthentication' AND revoked_at IS NULL
            AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() AND sign_in_revision=$2`, digest(string(pre)), s.revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied("authentication_required")
		}
		tag, err = tx.Exec(ctx, `UPDATE account_tokens SET consumed_at=clock_timestamp() WHERE token_hash=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()`, digest(string(request.Token)))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied("proof_invalid_or_expired")
		}
		if handed {
			// An administrator handed this link over; opening it proves
			// nothing about the mailbox, so the address stays as confirmed
			// or unconfirmed as it was.
			if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='ready' WHERE id=$1`, workflowID); err != nil {
				return err
			}
		} else {
			// Opening an emailed link proves the mailbox, so it confirms the
			// address too, unless another person has already confirmed it.
			// The person still sets their password either way.
			if _, err = tx.Exec(ctx, `SELECT grant_confirm_email($1)`, uid); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE account_workflows SET state='ready',mailbox_confirmed_at=clock_timestamp() WHERE id=$1`, workflowID); err != nil {
				return err
			}
		}
		var sessionID string
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,workflow_id,email_version,credential_version,recovery_version,lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
            SELECT $1,'enrollment',$2,id,$4,$5,$6,$7,$8,LEAST(expires_at,clock_timestamp()+interval '10 minutes'),LEAST(expires_at,clock_timestamp()+interval '10 minutes')
            FROM account_workflows WHERE id=$3 RETURNING id::text,absolute_expires_at`, digest(string(issued)), uid, workflowID, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion, state.SignInRevision).Scan(&sessionID, &expires)
		if err != nil {
			return err
		}
		if handed {
			return s.event(ctx, tx, "account_reset_link.opened", uid, "", map[string]string{"workflow_id": workflowID, "enrollment_session_id": sessionID})
		}
		return s.event(ctx, tx, "account_enrollment.mailbox_proved", uid, "", map[string]string{"workflow_id": workflowID, "enrollment_session_id": sessionID})
	})
	if err != nil {
		return nil, err
	}
	return &p.EnrollmentCredential{Family: "enrollment", Token: issued, CSRFToken: csrf(issued, p.EnrollmentFamily), ExpiresAt: stamp(expires)}, nil
}

func (s *Service) limitedEnrollment(ctx context.Context, tx pgx.Tx, token p.Secret) (actor, string, accountstate.State, error) {
	var a actor
	uid, err := accountstate.SessionUser(ctx, tx, digest(string(token)), "enrollment")
	if errors.Is(err, accountstate.ErrInvalidAuthority) {
		return a, "", accountstate.State{}, denied("authentication_required")
	}
	if err != nil {
		return a, "", accountstate.State{}, err
	}
	a.userID = uid
	var workflowID, mode, delivery string
	err = tx.QueryRow(ctx, `SELECT session.workflow_id::text,workflow.delivery FROM account_sessions session JOIN account_workflows workflow ON workflow.id=session.workflow_id
		WHERE session.token_hash=$1 AND session.family='enrollment'`, digest(string(token))).Scan(&workflowID, &delivery)
	if err != nil {
		return a, "", accountstate.State{}, err
	}
	state, _, err := s.enrollmentTarget(ctx, tx, uid, delivery != "handed")
	if err != nil {
		return a, "", state, err
	}
	if err = tx.QueryRow(ctx, `SELECT enrollment_password_mode FROM account_workflows WHERE id=$1 FOR UPDATE`, workflowID).Scan(&mode); err != nil {
		return a, "", state, err
	}
	if mode != "native" {
		return a, "", state, denied("mode_disabled")
	}
	if err = tx.QueryRow(ctx, `SELECT id::text FROM account_sessions WHERE token_hash=$1 FOR UPDATE`, digest(string(token))).Scan(&a.sessionID); err != nil {
		return a, "", state, err
	}
	if _, err = accountstate.SessionUser(ctx, tx, digest(string(token)), "enrollment"); errors.Is(err, accountstate.ErrInvalidAuthority) {
		return a, "", state, denied("authentication_required")
	}
	return a, workflowID, state, err
}

func (s *Service) CompleteEnrollment(ctx context.Context, token p.Secret, request p.PasswordCompletion) (*p.PasswordOperation, error) {
	if !p.Valid(request) {
		return nil, denied("invalid_request")
	}
	if s.enrollmentDirectory == nil || s.password == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{p.EnrollmentFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(token, p.EnrollmentFamily, request.BrowserContext); err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	deadline, _ := work.Deadline()
	uid, err := accountstate.SessionUser(work, s.pool, digest(string(token)), "enrollment")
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
	var username string
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		_, _, before, err = s.limitedEnrollment(ctx, tx, token)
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
		return tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1`, uid).Scan(&username)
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
	var ready bool
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		var workflow string
		var after accountstate.State
		owner, workflow, after, err = s.limitedEnrollment(ctx, tx, token)
		if err != nil {
			return err
		}
		if !sameSecurity(before, after) {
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
		op, err = accountstate.Claim(ctx, tx, uid, "enrollment", policy.Revision, deadline)
		if errors.Is(err, accountstate.ErrOperationInProgress) {
			return denied("operation_in_progress")
		}
		if err != nil {
			return err
		}
		if err = s.event(ctx, tx, "person_password.claimed", uid, "", map[string]string{"operation_id": op.ID, "source": "enrollment", "enrollment_session_id": owner.sessionID}); err != nil {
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
			return s.event(ctx, tx, "person_password."+string(outcome), uid, "", map[string]string{"operation_id": op.ID, "source": "enrollment", "enrollment_session_id": owner.sessionID})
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
	result.Source = "enrollment"
	return result, nil
}
