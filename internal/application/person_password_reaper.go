package application

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountstate"
)

// FinishStalePersonPasswords records password writes that never reported back,
// for example because Grant stopped mid-write, as unconfirmed, so they stop
// blocking the person. It never retries a write.
func (s *Service) FinishStalePersonPasswords(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT user_id::text FROM person_password_operations WHERE state='claimed' AND deadline_at<=clock_timestamp() ORDER BY user_id LIMIT 100`)
	if err != nil {
		return err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		lease, err := accountstate.AcquirePassword(ctx, s.pool, id)
		if err != nil {
			return err
		}
		err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, id); err != nil {
				return err
			}
			if _, err := accountstate.Read(ctx, tx, id, true); err != nil {
				return err
			}
			n, err := accountstate.FinishStale(ctx, tx, id)
			if err != nil || n == 0 {
				return err
			}
			return s.recordGeneric(ctx, tx, "person_password.unconfirmed", map[string]string{"user_id": id})
		})
		closeErr := lease.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
