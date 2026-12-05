package application

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// RequestView is one request with everything its page shows to the viewer.
type RequestView struct {
	Request   RequestRow
	Decisions []ApprovalDecisionRecord
	// Brings is every active group approving brings, the new ones first.
	Brings []BroughtGroup
	// Earlier are the subject's other requests for the same group or role,
	// newest first.
	Earlier []RequestRow
	History []HistoryEvent
	// CanDecide is true when the viewer may decide it now; CanWithdraw when
	// they asked for it for themselves and it still waits. Decided is true
	// once the viewer approved or rejected it.
	CanDecide, CanWithdraw, Decided bool
	// Rights is true for a role that carries a delegation: approving it
	// gives rights in Grant.
	Rights bool
	// RequesterEmailed is true when the decision is emailed to the requester
	// (RequesterTold).
	RequesterEmailed bool
}

// BroughtGroup is a group a request brings. Has is true when the subject
// has it now, until Until, or with no end when Until is nil.
type BroughtGroup struct {
	Name, DisplayName string
	Has               bool
	Until             *time.Time
}

const requestViewEarlier, requestViewHistory = 20, 50

// RequestView reads a request for viewerID: the requester, the subject,
// anyone who may approve it, or a root owner. Anyone else is told it was not
// found.
func (s *Service) RequestView(ctx context.Context, viewerID, requestID string) (RequestView, error) {
	var v RequestView
	request, err := s.GetRequestRow(ctx, requestID)
	if err != nil {
		return v, err
	}
	ok, err := s.canView(ctx, request.AccessRequest, viewerID)
	if err != nil {
		return v, err
	}
	if !ok {
		return v, &AppError{Kind: KindNotFound, Message: "access request was not found"}
	}
	v.Request = request
	if v.RequesterEmailed, err = s.RequesterTold(ctx, request.requesterID); err != nil {
		return v, err
	}
	if v.CanDecide, err = s.canDecide(ctx, s.pool, request.AccessRequest, viewerID); err != nil {
		return v, err
	}
	v.CanWithdraw = request.Status == "pending" && request.requesterID == viewerID && request.subjectID == viewerID
	if v.Decisions, err = s.ListApprovalDecisions(ctx, request.ID); err != nil {
		return v, err
	}
	if err = s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_decisions WHERE access_request_id=$1 AND approver_user_id=$2)`,
		request.ID, viewerID).Scan(&v.Decided); err != nil {
		return v, err
	}
	if v.Brings, err = s.requestBrings(ctx, request.AccessRequest); err != nil {
		return v, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+accessRequestColumns+`,subject.display_name,requester.display_name,
			COALESCE(role.display_name,grp.display_name)`+accessRequestJoins+`
		WHERE request.subject_user_id=$1 AND request.id<>$2 AND (request.target_role_id=$3 OR request.target_group_id=$3)
		ORDER BY request.created_at DESC,request.id DESC LIMIT $4`, request.subjectID, request.ID, request.Target.UID, requestViewEarlier)
	if err != nil {
		return v, err
	}
	if v.Earlier, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RequestRow, error) {
		var r RequestRow
		var chosen []string
		err := row.Scan(requestScan(&r.AccessRequest, &chosen, &r.SubjectName, &r.RequesterName, &r.TargetDisplayName)...)
		r.finish(chosen)
		return r, err
	}); err != nil {
		return v, err
	}
	history, err := s.ListEntityHistoryPage(ctx, "access_request", request.ID, Page{Limit: requestViewHistory})
	if err != nil {
		return v, err
	}
	v.History = history.Values
	if request.Target.Type == "role" {
		err = s.pool.QueryRow(ctx, `SELECT `+roleDelegates+` FROM roles role WHERE role.id=$1`, request.Target.UID).Scan(&v.Rights)
	}
	return v, err
}

// requestBrings lists the active groups a request's target gives, through
// includes too, and whether the subject has each now.
func (s *Service) requestBrings(ctx context.Context, request AccessRequest) ([]BroughtGroup, error) {
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE seed(group_id) AS (
			SELECT $1::uuid WHERE $2='group'
			UNION
			SELECT edge.granted_group_id FROM role_group_grants edge WHERE $2='role' AND edge.source_role_id=$1::uuid AND edge.ended_at IS NULL
		), reach(group_id) AS (
			SELECT seed.group_id FROM seed JOIN groups grp ON grp.id=seed.group_id AND grp.status='active'
			UNION
			SELECT edge.granted_group_id FROM reach JOIN group_grants edge ON edge.source_group_id=reach.group_id AND edge.ended_at IS NULL
			JOIN groups grp ON grp.id=edge.granted_group_id AND grp.status='active'
		) SELECT grp.name,grp.display_name FROM reach JOIN groups grp ON grp.id=reach.group_id`, request.Target.UID, request.Target.Type)
	if err != nil {
		return nil, err
	}
	brings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BroughtGroup, error) {
		var g BroughtGroup
		return g, row.Scan(&g.Name, &g.DisplayName)
	})
	if err != nil {
		return nil, err
	}
	has, err := s.UserGroupAccess(ctx, request.subjectID, "")
	if err != nil {
		return nil, err
	}
	ends := make(map[string]*time.Time, len(has))
	for _, g := range has {
		ends[g.Name] = g.EndsOn()
	}
	for i := range brings {
		brings[i].Until, brings[i].Has = ends[brings[i].Name]
	}
	slices.SortFunc(brings, func(a, b BroughtGroup) int {
		if a.Has != b.Has {
			if a.Has {
				return 1
			}
			return -1
		}
		if (a.Name == request.Target.Name) != (b.Name == request.Target.Name) {
			if a.Name == request.Target.Name {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return brings, nil
}

// RequestsWaitingFor counts what My account's menu shows: the person's own
// requests that wait for approval, and the requests that wait for their
// decision. Approver is true when they may decide requests at all.
func (s *Service) RequestsWaitingFor(ctx context.Context, userID string) (mine, waiting int, approver bool, err error) {
	counts, err := s.CountRequests(ctx, userID, RequestFilter{View: "waiting"})
	if err != nil {
		return 0, 0, false, err
	}
	err = s.pool.QueryRow(ctx, `WITH RECURSIVE `+actorRoles+` SELECT
		(SELECT count(*) FROM access_requests WHERE subject_user_id=$1 AND status='pending'),
		EXISTS (SELECT 1 FROM domain_owners owner JOIN domains there ON there.id=owner.domain_id AND there.status='active'
			WHERE owner.user_id=$1 AND owner.ended_at IS NULL)
		OR EXISTS (SELECT 1 FROM delegations delegation WHERE delegation.ended_at IS NULL AND '`+ActionApproveRequests+`'=ANY(delegation.actions)
			AND delegation.role_id IN (SELECT id FROM actor_roles))`, userID).Scan(&mine, &approver)
	return mine, counts.Waiting, approver || counts.Waiting > 0 || counts.ByMe > 0, err
}
