package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/personpassword"
)

// HandedLinkLifetime is how long a handed reset link works. It is shown to
// an administrator who passes it on at once; an emailed link waits in a
// mailbox and works for 24 hours.
const HandedLinkLifetime = 30 * time.Minute

// HandedLink is a set-password link an administrator hands to a person
// themself, instead of Grant emailing it.
type HandedLink struct {
	URL       string
	ExpiresAt time.Time
	// Notified says the person's confirmed address is told, without the
	// link, that an administrator made it.
	Notified bool
}

// MakeResetLink makes a person a single-use link to set a new password and
// returns it, to be shown to the administrator once. It is how people whose
// self-service password reset is off get back in, and it works for anyone
// active, address or not. Management calls it after authorizing the
// administrator, whose ID is the context's actor; no public route reaches it.
//
// It is the same enrollment workflow and token as an emailed link and
// replaces earlier unused ones, but its workflow says delivery handed: the
// link lives 30 minutes, is never stored in plain text or queued as mail,
// and opening it doesn't confirm the address (RedeemEnrollmentProof).
func (s *Service) MakeResetLink(ctx context.Context, uid string) (link string, expires time.Time, notified bool, err error) {
	out, err := s.makeResetLink(ctx, uid)
	if err != nil {
		return "", time.Time{}, false, err
	}
	return out.URL, out.ExpiresAt, out.Notified, nil
}

func (s *Service) makeResetLink(ctx context.Context, uid string) (*HandedLink, error) {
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
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		if before, _, err = s.enrollmentTarget(ctx, tx, uid, false); err != nil {
			return err
		}
		if policy, err = personpassword.Read(ctx, tx); err != nil {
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
	// As for an emailed link: the person's LDAP entry must be there to take
	// the password the link sets.
	check, stop := context.WithTimeout(work, 5*time.Second)
	err = s.enrollmentDirectory.CheckEnrollmentTarget(check, username, policy)
	if err == nil {
		err = check.Err()
	}
	stop()
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	out := &HandedLink{}
	err = lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error {
		after, email, err := s.enrollmentTarget(ctx, tx, uid, false)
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
		return s.queueHandedLink(ctx, tx, uid, after, email, out)
	})
	if err != nil {
		return nil, safeError(err)
	}
	return out, nil
}

func (s *Service) queueHandedLink(ctx context.Context, tx pgx.Tx, uid string, state accountstate.State, email string, out *HandedLink) error {
	madeBy := change.Actor(ctx)
	// Like a new emailed link, this replaces every unused one, emailed or
	// handed; the enrollment trigger revokes their tokens and unsent mail.
	if _, err := tx.Exec(ctx, `UPDATE account_workflows SET state='cancelled',ended_at=clock_timestamp() WHERE user_id=$1 AND purpose='enrollment' AND ended_at IS NULL`, uid); err != nil {
		return err
	}
	var workflow string
	err := tx.QueryRow(ctx, `INSERT INTO account_workflows(user_id,purpose,email_version,credential_version,recovery_version,lifecycle_version,enrollment_password_mode,delivery,made_by,expires_at)
		VALUES($1,'enrollment',$2,$3,$4,$5,'native','handed',NULLIF($6,'')::uuid,clock_timestamp()+make_interval(secs=>$7)) RETURNING id::text,expires_at`,
		uid, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion, state.LifecycleVersion, madeBy, HandedLinkLifetime.Seconds()).Scan(&workflow, &out.ExpiresAt)
	if err != nil {
		return err
	}
	proof, err := secret()
	if err != nil {
		return err
	}
	// Only the digest is stored. The link exists in plain text only in
	// this answer, which management shows once.
	if _, err = tx.Exec(ctx, `INSERT INTO account_tokens(token_hash,user_id,workflow_id,purpose,email_version,credential_version,recovery_version,authentication_version,lifecycle_version,sign_in_revision,expires_at)
		VALUES($1,$2,$3,'enrollment',$4,$5,$6,$7,$8,$9,$10)`, digest(string(proof)), uid, workflow, state.EmailVersion, state.CredentialVersion, state.RecoveryVersion,
		state.AuthenticationVersion, state.LifecycleVersion, state.SignInRevision, out.ExpiresAt); err != nil {
		return err
	}
	// A confirmed mailbox hears that a link was made, without the link, so
	// a person who didn't ask can tell someone. An unconfirmed address may
	// not be theirs, so it hears nothing.
	notice := "none"
	if state.VerifiedEmailVersion != nil && *state.VerifiedEmailVersion == state.EmailVersion && accountmail.ValidAddress(email) {
		if _, err = s.queueNotice(ctx, tx, uid, state, email, accountmail.NoticeResetLink, madeBy); err != nil {
			if errors.Is(err, accountmail.ErrQueueFull) {
				return denied("temporarily_unavailable")
			}
			return err
		}
		out.Notified, notice = true, "queued"
	}
	out.URL = s.config.Origin + "/reset-password#token=" + string(proof)
	// Recorded with the caller's context, so the administrator is the actor.
	event, err := change.NewGenericEvent("account_reset_link.made", map[string]string{"user_id": uid, "workflow_id": workflow, "notice": notice}, time.Now().UTC())
	if err != nil {
		return err
	}
	return s.recorder.Record(ctx, tx, event)
}
