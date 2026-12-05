package application

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// Frame is what the management top bar shows on every page: how many
// requests wait for the viewer's decision, and, for root owners, the state of
// the directory sync.
type Frame struct {
	Waiting int
	// SyncStatus is the reconciler's state for root owners: disabled, idle,
	// running, succeeded, degraded or failed. Empty for everyone else.
	SyncStatus string
}

func (s *Service) Frame(ctx context.Context, userID string, rootOwner bool) (Frame, error) {
	var out Frame
	waiting, err := s.countDecidable(ctx, userID)
	if err != nil {
		return out, err
	}
	out.Waiting = waiting
	if rootOwner {
		err := s.pool.QueryRow(ctx, `SELECT status FROM ldap_reconciler_state WHERE singleton`).Scan(&out.SyncStatus)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return out, err
		}
	}
	return out, nil
}

// Totals are how many of each kind Home counts: what isn't retired, people
// without the break-glass account, and domains without the root.
type Totals struct{ People, ServiceAccounts, Groups, Roles, Domains, Services int }

func (s *Service) Totals(ctx context.Context) (Totals, error) {
	var t Totals
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users WHERE kind='person' AND NOT is_break_glass AND status<>'retired'),
		(SELECT count(*) FROM users WHERE kind='service' AND status<>'retired'),
		(SELECT count(*) FROM groups WHERE status<>'retired'),
		(SELECT count(*) FROM roles WHERE status<>'retired'),
		(SELECT count(*) FROM domains WHERE status<>'retired' AND parent_id IS NOT NULL),
		(SELECT count(*) FROM services)`).Scan(&t.People, &t.ServiceAccounts, &t.Groups, &t.Roles, &t.Domains, &t.Services)
	return t, err
}

// countDecidable counts the pending requests userID may decide now.
func (s *Service) countDecidable(ctx context.Context, userID string) (int, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+accessRequestColumns+accessRequestJoins+`
		WHERE request.status='pending' AND request.requester_user_id<>$1 AND request.subject_user_id IS DISTINCT FROM $1::uuid
			AND NOT EXISTS (SELECT 1 FROM approval_decisions d WHERE d.access_request_id=request.id AND d.approver_user_id=$1)`, userID)
	if err != nil {
		return 0, err
	}
	pending, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AccessRequest, error) { return scanAccessRequest(row) })
	if err != nil {
		return 0, err
	}
	count := 0
	for _, request := range pending {
		ok, err := mayApprove(ctx, s.pool, userID, request)
		if err != nil {
			return 0, err
		}
		if ok {
			count++
		}
	}
	return count, nil
}
