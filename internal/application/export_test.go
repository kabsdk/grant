package application

// The person-password write protocol below is the one the removed
// `grant credentials set-ldap-password` command used. Tests keep it as a
// stand-in writer to exercise the shared claim, exclusion and resolution
// machinery that selfservice password writes rely on.

import (
	"context"
	"errors"

	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/personpassword"

	"github.com/jackc/pgx/v5"
)

// PersonPasswordWriter performs one bounded write, closes its directory
// connection on cancellation, and reports only a safe outcome. It cannot
// persist passwords or retry. The phase-2 CLI retains its private LDAP access.
type PersonPasswordWriter interface {
	WritePersonPassword(context.Context, string, string) (accountstate.WriteOutcome, error)
}

// ErrPasswordUnconfirmed means Grant couldn't confirm the password write.
var ErrPasswordUnconfirmed = errors.New("the password write was not confirmed")

func validatePersonPassword(password, confirmation string, policy PersonPasswordPolicy) error {
	if err := personpassword.Validate(password, confirmation, policy); err != nil {
		if errors.Is(err, personpassword.ErrTooLong) {
			return &AppError{Kind: KindValidation, Field: "password", Message: personpassword.ErrTooLong.Error()}
		}
		return &AppError{Kind: KindValidation, Field: "password", Message: "passwords must match and meet the person-password input, length and common-value policy"}
	}
	return nil
}

// SetPersonLDAPPassword is a private CLI command, never a management-token or
// account-session command. No account principal is converted into a manager.
func (s *Service) SetPersonLDAPPassword(ctx context.Context, username, password, confirmation string, writer PersonPasswordWriter) (accountstate.PasswordOperation, error) {
	if change.Source(ctx) != "cli" {
		return accountstate.PasswordOperation{}, &AppError{Kind: KindForbidden, Message: "person password provisioning requires the private CLI"}
	}
	if writer == nil {
		return accountstate.PasswordOperation{}, &AppError{Kind: KindUnavailable, Message: "person password writer is unavailable"}
	}
	user, err := s.FindUserByUsername(ctx, username)
	if err != nil {
		return accountstate.PasswordOperation{}, err
	}
	if user.IsBreakGlass() || user.Kind != UserKindPerson || user.Status == "retired" {
		return accountstate.PasswordOperation{}, &AppError{Kind: KindForbidden, Message: "this user has no provisionable person LDAP password"}
	}
	commandCtx, cancel := context.WithTimeout(ctx, accountstate.OperationBudget)
	defer cancel()
	deadline, _ := commandCtx.Deadline()
	lease, err := accountstate.AcquirePassword(commandCtx, s.pool, user.ID)
	if err != nil {
		return accountstate.PasswordOperation{}, err
	}
	defer lease.Close()
	var op accountstate.PasswordOperation
	var claimReady bool
	// Writes that never reported back are finished first, in their own commit.
	err = lease.Transact(commandCtx, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(txCtx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, user.ID); err != nil {
			return err
		}
		if _, err := accountstate.Read(txCtx, tx, user.ID, true); err != nil {
			return err
		}
		count, err := accountstate.FinishStale(txCtx, tx, user.ID)
		if err != nil || count == 0 {
			return err
		}
		return s.recordGeneric(txCtx, tx, "person_password.unconfirmed", map[string]string{"user_id": user.ID})
	})
	if err != nil {
		return op, err
	}
	err = lease.Transact(commandCtx, func(txCtx context.Context, tx pgx.Tx) error {
		var status, kind string
		var protected bool
		if err := tx.QueryRow(txCtx, `SELECT status,kind,is_break_glass FROM users WHERE id=$1 FOR UPDATE`, user.ID).Scan(&status, &kind, &protected); err != nil {
			return err
		}
		if status == "retired" || kind != UserKindPerson || protected {
			return &AppError{Kind: KindForbidden, Message: "this user has no provisionable person LDAP password"}
		}
		if _, err := accountstate.Read(txCtx, tx, user.ID, true); err != nil {
			return err
		}
		policy, err := readPersonPasswordPolicy(txCtx, tx)
		if err != nil {
			return err
		}
		if err := validatePersonPassword(password, confirmation, policy); err != nil {
			return err
		}
		// The packaged common-value check also applies to private provisioning.
		// Private provisioning remains available without public projection trust.
		op, err = accountstate.Claim(txCtx, tx, user.ID, "cli", policy.Revision, deadline)
		if err != nil {
			return err
		}
		if err := s.recordGeneric(txCtx, tx, "person_password.claimed", map[string]string{"user_id": user.ID, "operation_id": op.ID}); err != nil {
			return err
		}
		claimReady = true
		return nil
	})
	if err != nil {
		// A failed COMMIT may have succeeded. If an intent ID was allocated,
		// report it unconfirmed and never dispatch LDAP from this call.
		if claimReady {
			op.State = string(accountstate.Uncertain)
			return op, ErrPasswordUnconfirmed
		}
		return accountstate.PasswordOperation{}, err
	}
	outcome := accountstate.RunClaimed(ctx, lease, op, func(writeCtx context.Context) (accountstate.WriteOutcome, error) {
		return writer.WritePersonPassword(writeCtx, user.Username, password)
	}, func(txCtx context.Context, tx pgx.Tx, outcome accountstate.WriteOutcome) error {
		if err := s.recordGeneric(txCtx, tx, "person_password."+string(outcome), map[string]string{"user_id": user.ID, "operation_id": op.ID}); err != nil {
			return err
		}
		if outcome == accountstate.Succeeded {
			return s.recordGeneric(txCtx, tx, "directory_password.set", map[string]string{"user_id": user.ID, "operation_id": op.ID})
		}
		return nil
	})
	op.State = string(outcome)
	switch outcome {
	case accountstate.Succeeded:
		return op, nil
	case accountstate.Rejected:
		return op, &AppError{Kind: KindValidation, Message: "directory rejected the password write; browser authority remains revoked"}
	case accountstate.NotSent:
		return op, &AppError{Kind: KindUnavailable, Message: "password was not sent to the directory; browser authority remains revoked"}
	default:
		return op, ErrPasswordUnconfirmed
	}
}

// EffectiveNow lets tests compare the shared effective-access query with the
// other ways Grant works out access.
var EffectiveNow = effectiveNow
