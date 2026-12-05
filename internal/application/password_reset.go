package application

import (
	"context"
	"errors"
	"strings"
	"time"

	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// Administrators help people into their account from the person's page:
// Reset password emails a link to set a new password, which also verifies the
// address; Send confirmation email asks them to sign in and confirm the
// address, keeping their password.

// PersonVerification asks a person to confirm their current address.
type PersonVerification interface {
	SendEmailVerification(ctx context.Context, userID string) error
}

func (s *Service) ConfigurePersonVerification(verification PersonVerification) {
	s.personVerification = verification
}

// PasswordResetAvailable reports whether administrators can email
// set-password links.
func (s *Service) PasswordResetAvailable() bool { return s.personOnboarding != nil }

// EmailVerificationAvailable reports whether administrators can email
// verification links.
func (s *Service) EmailVerificationAvailable() bool { return s.personVerification != nil }

// AccountEmail says where an account email is going.
type AccountEmail struct {
	Username, Email string
}

// SendPasswordReset emails a person a link to set a new password, whether or
// not their address is verified; using it verifies the address. Nobody but
// the person chooses the password.
func (s *Service) SendPasswordReset(ctx context.Context, username string) (AccountEmail, error) {
	if s.personOnboarding == nil {
		return AccountEmail{}, &AppError{Kind: KindUnavailable, Message: "set-password emails are not enabled"}
	}
	person, err := s.mailablePerson(ctx, username)
	if err != nil {
		return AccountEmail{}, err
	}
	// A link in the mailbox is exactly what a group with self-service
	// password reset off is protecting its members from. Selfservice checks
	// again when it queues the link and when the link is opened.
	if err := refuseEmailedReset(ctx, s.pool, person.id, person.Username); err != nil {
		return AccountEmail{}, err
	}
	return person.AccountEmail, accountMailError(s.personOnboarding.SendPasswordSetup(ctx, person.id))
}

// refuseEmailedReset refuses emailing a set-password link to a person for
// whom a group turns self-service password reset off, naming the groups and
// how the person gets them, so the administrator sees what to change.
func refuseEmailedReset(ctx context.Context, db accountstate.Queryer, userID, username string) error {
	blockers, err := accountstate.ResetBlockers(ctx, db, userID)
	if err != nil || len(blockers) == 0 {
		return err
	}
	return &AppError{Kind: KindConflict, Message: "Self-service password reset is off for " + username + ", so Grant doesn't email them a link to set their password: whoever reads their mailbox could choose it. " +
		username + " is a member of " + strings.Join(accountstate.DescribeResetBlockers(blockers), "; ") + ". Make them a reset link instead and hand it to them yourself."}
}

// PersonResetLinks makes a person a single-use set-password link for an
// administrator to hand over, never emailed (accounts.Service.MakeResetLink).
// It returns the link, when it stops working, and whether the person's
// confirmed address is told that it was made.
type PersonResetLinks interface {
	MakeResetLink(ctx context.Context, userID string) (link string, expires time.Time, notified bool, err error)
}

// ResetLinkAvailable reports whether administrators can make reset links.
func (s *Service) ResetLinkAvailable() bool { return s.resetLinks != nil }

// PasswordResetLink is a reset link to show the administrator once.
type PasswordResetLink struct {
	Username  string
	Link      string
	ExpiresAt time.Time
	// Notified says the person's confirmed address gets a notice, without
	// the link, that it was made.
	Notified bool
}

// MakePasswordResetLink makes an active person a single-use link to set a
// new password, valid for 30 minutes, for the administrator to hand over
// in person or over a channel they trust. It is how people whose
// self-service password reset is off get back in, so it works whatever
// their groups, and without an email address. It needs what an emailed reset
// needs, manage_users and root ownership for people who administer
// something, and root ownership for people whose reset is off too. The break-glass administrator has both, so a root owner who
// forgot their password can be let back in by signing in as it.
func (s *Service) MakePasswordResetLink(ctx context.Context, username string) (PasswordResetLink, error) {
	if s.resetLinks == nil {
		return PasswordResetLink{}, &AppError{Kind: KindUnavailable, Message: "reset links need selfservice, which isn't enabled"}
	}
	var userID string
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var kind, status string
		var breakGlass bool
		err := tx.QueryRow(ctx, `SELECT id::text,kind,status,is_break_glass FROM users WHERE username=$1`, username).Scan(&userID, &kind, &status, &breakGlass)
		if err != nil {
			return databaseError(scanNotFound(err, "user"), "user")
		}
		if err := authorizeObject(ctx, tx, ActionManageUsers, "user", userID); err != nil {
			return err
		}
		if err := authorizeAccountOf(ctx, tx, userID); err != nil {
			return err
		}
		if err := authorizeRecoveryOf(ctx, tx, userID); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		switch {
		case kind != UserKindPerson || breakGlass:
			return &AppError{Kind: KindConflict, Message: "only people get reset links"}
		case status != "active":
			return &AppError{Kind: KindConflict, Message: "only an active person gets a reset link"}
		}
		return nil
	})
	if err != nil {
		return PasswordResetLink{}, err
	}
	link, expires, notified, err := s.resetLinks.MakeResetLink(ctx, userID)
	if err != nil {
		return PasswordResetLink{}, accountMailError(err)
	}
	return PasswordResetLink{Username: username, Link: link, ExpiresAt: expires, Notified: notified}, nil
}

// PasswordResetBlockedBy explains, one line per group, what turns
// self-service password reset off for a person; none means it is allowed.
func (s *Service) PasswordResetBlockedBy(ctx context.Context, userID string) ([]string, error) {
	blockers, err := accountstate.ResetBlockers(ctx, s.pool, userID)
	return accountstate.DescribeResetBlockers(blockers), err
}

// SendEmailVerification asks a person to sign in and confirm their current
// address. It refuses while the address is verified or a link is waiting.
func (s *Service) SendEmailVerification(ctx context.Context, username string) (AccountEmail, error) {
	if s.personVerification == nil {
		return AccountEmail{}, &AppError{Kind: KindUnavailable, Message: "verification emails are not enabled"}
	}
	person, err := s.mailablePerson(ctx, username)
	if err != nil {
		return AccountEmail{}, err
	}
	switch {
	case person.verified:
		return AccountEmail{}, &AppError{Kind: KindConflict, Message: "the email address is already verified"}
	case person.waiting:
		return AccountEmail{}, &AppError{Kind: KindConflict, Message: "a verification email is already waiting; it works for 24 hours"}
	}
	return person.AccountEmail, accountMailError(s.personVerification.SendEmailVerification(ctx, person.id))
}

type mailablePerson struct {
	AccountEmail
	id                string
	verified, waiting bool
}

// verificationSentAt is when the waiting verification link was sent, or null.
// The query names the user u.
const verificationSentAt = `(SELECT max(token.created_at) FROM account_tokens token
	JOIN account_workflows workflow ON workflow.id=token.workflow_id
	WHERE workflow.user_id=u.id AND workflow.purpose='current_verification' AND workflow.ended_at IS NULL
	AND token.consumed_at IS NULL AND token.revoked_at IS NULL AND token.expires_at>clock_timestamp())`

// mailablePerson authorizes emailing an active person about their account.
func (s *Service) mailablePerson(ctx context.Context, username string) (mailablePerson, error) {
	var out mailablePerson
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var kind, status string
		var breakGlass bool
		err := tx.QueryRow(ctx, `SELECT u.id::text,u.username,u.email,u.kind,u.status,u.is_break_glass,
			COALESCE(security.verified_email_version=security.email_version,false),`+verificationSentAt+` IS NOT NULL
			FROM users u LEFT JOIN account_security_state security ON security.user_id=u.id WHERE u.username=$1`, username).
			Scan(&out.id, &out.Username, &out.Email, &kind, &status, &breakGlass, &out.verified, &out.waiting)
		if err != nil {
			return databaseError(scanNotFound(err, "user"), "user")
		}
		if err := authorizeObject(ctx, tx, ActionManageUsers, "user", out.id); err != nil {
			return err
		}
		if err := authorizeAccountOf(ctx, tx, out.id); err != nil {
			return err
		}
		switch {
		case kind != UserKindPerson || breakGlass:
			return &AppError{Kind: KindConflict, Message: "only people get account emails"}
		case status != "active":
			return &AppError{Kind: KindConflict, Message: "only an active person gets account emails"}
		}
		return nil
	})
	return out, err
}

// accountMailError explains why selfservice refused to send.
func accountMailError(err error) error {
	var refused interface{ AccountCode() string }
	if err == nil || !errors.As(err, &refused) {
		return err
	}
	switch refused.AccountCode() {
	case "rate_limited":
		return &AppError{Kind: KindConflict, Message: "Grant emailed this person in the last minute, or five times this hour; try again later"}
	case "operation_in_progress":
		return &AppError{Kind: KindConflict, Message: "a password change for this person is still running; try again in a moment"}
	case "state_changed":
		return &AppError{Kind: KindConflict, Message: "this changed meanwhile; reload the page and try again"}
	case "invalid_request":
		return &AppError{Kind: KindConflict, Message: "this person can't receive account email; check their address"}
	case "self_service_reset_off":
		return &AppError{Kind: KindConflict, Message: "self-service password reset is off for this person, so Grant doesn't email them a set-password link; reload their page to see why, and make them a reset link instead"}
	case "temporarily_unavailable":
		return &AppError{Kind: KindUnavailable, Message: "the person's LDAP entry or the password rules aren't ready yet; try again shortly"}
	}
	return &AppError{Kind: KindUnavailable, Message: "the email could not be sent; try again"}
}
