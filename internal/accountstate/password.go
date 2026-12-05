package accountstate

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// PasswordsSinceRetirement are the passwords u chose through Grant that its
// directory entry still has: retiring someone deletes their entry, password
// and all.
const PasswordsSinceRetirement = `FROM person_password_operations operation WHERE operation.user_id=u.id
			AND (operation.state='succeeded' OR (operation.state='resolved' AND operation.resolution_evidence='directory_completed'))
			AND operation.completed_at>COALESCE((SELECT max(event.occurred_at) FROM audit_event_entities entity
				JOIN audit_events event ON event.id=entity.audit_event_id
				WHERE entity.entity_type='user' AND entity.entity_id=u.id AND event.event_type='user.retired'),'-infinity')`

type WriteOutcome string

// errNotClaimed means the write is no longer in flight, for example because
// its deadline passed.
var errNotClaimed = errors.New("the password write is no longer in flight")

const (
	Succeeded WriteOutcome = "succeeded"
	Rejected  WriteOutcome = "rejected"
	NotSent   WriteOutcome = "not_sent"
	Uncertain WriteOutcome = "uncertain"
)

type PasswordOperation struct {
	ID, UserID, State string
	Deadline          time.Time
	CreatedAt         time.Time
}

// FinishStale records writes that never reported back by their deadline, for
// example because Grant stopped mid-write, as unconfirmed, so they stop
// blocking the person. It runs under the same user exclusion lock.
func FinishStale(ctx context.Context, tx pgx.Tx, userID string) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE person_password_operations
		SET state='uncertain',result_category='outcome_unknown',completed_at=clock_timestamp(),
		quarantine_until=GREATEST(deadline_at,clock_timestamp())+$2*interval '1 second'
		WHERE user_id=$1 AND state='claimed' AND deadline_at<=clock_timestamp()`,
		userID, int64(DirectoryWriteBudget/time.Second))
	return tag.RowsAffected(), err
}

// Claim is used only after the command has established its own authority and
// locked user then security state. Public commands must additionally consume
// their exact proof inside this transaction, before committing the claim.
func Claim(ctx context.Context, tx pgx.Tx, userID, source string, policyRevision int64, deadline time.Time) (PasswordOperation, error) {
	var running bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM person_password_operations
		WHERE user_id=$1 AND state='claimed')`, userID).Scan(&running); err != nil {
		return PasswordOperation{}, err
	}
	if running {
		return PasswordOperation{}, ErrOperationInProgress
	}
	if err := InvalidatePassword(ctx, tx, userID); err != nil {
		return PasswordOperation{}, err
	}
	op := PasswordOperation{UserID: userID, State: "claimed", Deadline: deadline}
	err := tx.QueryRow(ctx, `INSERT INTO person_password_operations
		(user_id,source,policy_revision,credential_version,recovery_version,deadline_at)
		SELECT user_id,$2,$3,credential_version,recovery_version,$4 FROM account_security_state WHERE user_id=$1
		RETURNING id::text,created_at`, userID, source, policyRevision, deadline).Scan(&op.ID, &op.CreatedAt)
	return op, err
}

// MarkDispatch commits a dispatch marker before invoking the writer. Grant
// never retries a write on its own.
func MarkDispatch(ctx context.Context, tx pgx.Tx, opID string) error {
	tag, err := tx.Exec(ctx, `UPDATE person_password_operations SET dispatched_at=clock_timestamp()
		WHERE id=$1 AND state='claimed' AND dispatched_at IS NULL AND deadline_at>clock_timestamp()`, opID)
	if err == nil && tag.RowsAffected() != 1 {
		return errNotClaimed
	}
	return err
}

func Finish(ctx context.Context, tx pgx.Tx, opID string, outcome WriteOutcome) error {
	category := map[WriteOutcome]string{
		Succeeded: "success", Rejected: "directory_rejected", NotSent: "not_sent", Uncertain: "outcome_unknown",
	}[outcome]
	if category == "" {
		return errors.New("unsupported password outcome")
	}
	tag, err := tx.Exec(ctx, `UPDATE person_password_operations
		SET state=$2,result_category=$3,completed_at=clock_timestamp(),
		quarantine_until=CASE WHEN $2='uncertain' THEN clock_timestamp()+$4*interval '1 second' ELSE NULL END
		WHERE id=$1 AND state='claimed'`, opID, string(outcome), category, int64(DirectoryWriteBudget/time.Second))
	if err == nil && tag.RowsAffected() != 1 {
		return errNotClaimed
	}
	return err
}
