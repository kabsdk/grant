package application

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountstate"
	"grant/internal/personpassword"
)

type PersonPasswordPolicyProjector interface {
	ProjectPolicy(context.Context, personpassword.Policy) error
}

// ReconcilePersonPasswordPolicy uses private policy privileges under the
// exclusive policy lock. It never writes passwords or service-account policy.
func (s *Service) ReconcilePersonPasswordPolicy(ctx context.Context, projector PersonPasswordPolicyProjector) error {
	if projector == nil {
		return &AppError{Kind: KindUnavailable, Message: "person policy projector unavailable"}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	lease, err := accountstate.AcquirePolicy(ctx, s.pool)
	if err != nil {
		return err
	}
	defer lease.Close()
	var policy personpassword.Policy
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		policy, err = personpassword.Read(ctx, tx)
		return err
	})
	if err != nil {
		return err
	}
	projectionErr := projector.ProjectPolicy(ctx, policy)
	finish, stop := context.WithTimeout(context.WithoutCancel(ctx), accountstate.TransactionBudget)
	defer stop()
	err = lease.Transact(finish, func(ctx context.Context, tx pgx.Tx) error {
		status := "applied"
		if projectionErr != nil {
			status = "failed"
		}
		tag, err := tx.Exec(ctx, `UPDATE person_password_policy SET projection_status=$2,
		 applied_revision=CASE WHEN $2='applied' THEN revision ELSE applied_revision END,updated_at=clock_timestamp() WHERE revision=$1`, policy.Revision, status)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return &AppError{Kind: KindConflict, Message: "person policy changed during projection"}
		}
		// The rules are applied again every five minutes, and every ten
		// seconds while LDAP refuses them: history keeps only a new outcome.
		already := policy.ProjectionStatus == status &&
			(status != "applied" || policy.AppliedRevision != nil && *policy.AppliedRevision == policy.Revision)
		if already {
			return nil
		}
		return s.recordGeneric(ctx, tx, "person_password_policy."+status, personPolicyAudit(policy))
	})
	if err != nil {
		return err
	}
	return projectionErr
}

// SetPersonPasswordPolicy changes the password rules for every person. Root
// owners change them from management; Grant then applies them to LDAP.
func (s *Service) SetPersonPasswordPolicy(ctx context.Context, expected int64, minimum, age, history int, requireMix, requireSpecial bool) (PersonPasswordPolicy, error) {
	if minimum < personpassword.MinimumLength || minimum > personpassword.MaximumLength || age != 0 && (age < 3600 || age > 31536000) || history < 0 || history > 24 {
		return PersonPasswordPolicy{}, &AppError{Kind: KindValidation, Message: fmt.Sprintf("minimum length must be %d–%d, expiry off or 1 hour to 1 year, and history 0–24", personpassword.MinimumLength, personpassword.MaximumLength)}
	}
	lease, err := accountstate.AcquirePolicy(ctx, s.pool)
	if err != nil {
		return PersonPasswordPolicy{}, err
	}
	defer lease.Close()
	var out PersonPasswordPolicy
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); err != nil {
			return err
		}
		current, err := personpassword.Read(ctx, tx)
		if err != nil {
			return err
		}
		if current.Revision != expected {
			return precondition("password rules")
		}
		if current.MinimumLength == minimum && current.MaximumAgeSeconds == age && current.HistoryCount == history && current.RequireMix == requireMix && current.RequireSpecial == requireSpecial {
			out = current
			return nil
		}
		if _, err = tx.Exec(ctx, `UPDATE person_password_policy SET minimum_length=$2,maximum_age_seconds=$3,history_count=$4,require_mix=$5,require_special=$6 WHERE revision=$1`, expected, minimum, age, history, requireMix, requireSpecial); err != nil {
			return err
		}
		if out, err = personpassword.Read(ctx, tx); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "person_password_policy.changed", personPolicyAudit(out))
	})
	return out, err
}

func personPolicyAudit(p personpassword.Policy) map[string]string {
	return map[string]string{"policy": "person", "revision": strconv.FormatInt(p.Revision, 10),
		"minimum_length": strconv.Itoa(p.MinimumLength), "maximum_age_seconds": strconv.Itoa(p.MaximumAgeSeconds),
		"history_count": strconv.Itoa(p.HistoryCount), "require_mix": strconv.FormatBool(p.RequireMix), "require_special": strconv.FormatBool(p.RequireSpecial), "denylist_revision": p.DenylistRevision}
}
