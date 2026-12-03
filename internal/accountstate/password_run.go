package accountstate

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// RunClaimed dispatches at most once and retains the original operation budget.
// It never stores a password or follows a browser/CLI cancellation after claim.
// The callback commits result audit in the same transaction as Finish.
func RunClaimed(ctx context.Context, lease *Lease, op PasswordOperation, write func(context.Context) (WriteOutcome, error), audit func(context.Context, pgx.Tx, WriteOutcome) error) WriteOutcome {
	work, cancel := context.WithDeadline(context.WithoutCancel(ctx), op.Deadline.Add(-TransactionBudget))
	defer cancel()
	err := lease.Transact(work, func(ctx context.Context, tx pgx.Tx) error { return MarkDispatch(ctx, tx, op.ID) })
	outcome := NotSent
	if err == nil {
		check, stop := context.WithTimeout(work, LockBudget)
		err = lease.Check(check)
		stop()
		if err == nil {
			attempt, stop := context.WithTimeout(work, 9*time.Second)
			var writeErr error
			outcome, writeErr = write(attempt)
			if attempt.Err() != nil || writeErr != nil && outcome == Succeeded {
				outcome = Uncertain
			}
			stop()
		}
	}
	if outcome != Succeeded && outcome != Rejected && outcome != NotSent {
		outcome = Uncertain
	}
	finish, stop := context.WithDeadline(context.WithoutCancel(ctx), op.Deadline)
	defer stop()
	err = lease.Transact(finish, func(ctx context.Context, tx pgx.Tx) error {
		if err := Finish(ctx, tx, op.ID, outcome); err != nil {
			return err
		}
		return audit(ctx, tx, outcome)
	})
	if err != nil {
		return Uncertain
	}
	return outcome
}
