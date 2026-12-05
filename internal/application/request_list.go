package application

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// RequestRow is a request as the requests list shows it: with the names of
// the people and of what is asked for.
type RequestRow struct {
	AccessRequest
	SubjectName, RequesterName, TargetDisplayName string
	// Waiting marks a request the viewer may decide now.
	Waiting bool
}

// RequestCounts are how many requests the viewer sees in each view: ByMe
// those they decided, Pending those nobody has decided yet. Matched is how
// many in the filter's view match its Query.
type RequestCounts struct{ Waiting, Decided, All, ByMe, Pending, Matched int }

// RequestFilter picks a view: waiting (for the viewer's decision), decided,
// byme (those the viewer approved or rejected), pending, or all.
// SubjectID keeps the requests for one account; Query those whose person,
// group, role or service contains it.
type RequestFilter struct {
	View, SubjectID, Query string
	Offset, Limit          int
}

// visibleRequests lists the requests $1 may see, each marked waiting when $1
// may decide it now. It is canView and canDecide in one query, so a list
// can be counted and paged without asking about each request: owners of the
// target's domain or one above it, and holders of a role with an
// approve_requests delegation there that covers the target, may approve. A
// role that carries a delegation needs an owner of every domain it delegates
// in. Root owners see every request.
const visibleRequests = `WITH RECURSIVE ` + actorRoles + `, owned AS (
		SELECT owner.domain_id FROM domain_owners owner JOIN users member ON member.id=owner.user_id AND member.status='active'
		WHERE owner.user_id=$1 AND owner.ended_at IS NULL
	), grants(delegation_id,domain_id) AS (
		SELECT NULL::uuid,domain_id FROM owned
		UNION ALL
		SELECT delegation.id,delegation.domain_id FROM delegations delegation
		WHERE delegation.ended_at IS NULL AND '` + ActionApproveRequests + `'=ANY(delegation.actions) AND delegation.role_id IN (SELECT id FROM actor_roles)
	), reach(delegation_id,id) AS (
		SELECT delegation_id,domain_id FROM grants
		UNION ALL
		SELECT reach.delegation_id,child.id FROM domains child JOIN reach ON child.parent_id=reach.id
	), asked AS (
		SELECT request.id,request.status,request.requester_user_id,request.subject_user_id,request.target_role_id,request.target_group_id,
			target_domain.id AS domain_id,target_domain.status AS domain_status
		FROM access_requests request
		LEFT JOIN roles role ON role.id=request.target_role_id LEFT JOIN groups grp ON grp.id=request.target_group_id
		JOIN domains target_domain ON target_domain.id=COALESCE(role.domain_id,grp.domain_id)
	), approvable AS (
		SELECT asked.id FROM asked WHERE asked.domain_status='active'
		  AND EXISTS (SELECT 1 FROM reach WHERE reach.id=asked.domain_id AND (reach.delegation_id IS NULL
			OR NOT EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=reach.delegation_id)
			OR EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=reach.delegation_id
				AND (target.group_id=asked.target_group_id OR target.role_id=asked.target_role_id))))
		  AND (asked.target_role_id IS NULL OR NOT EXISTS (SELECT 1 FROM delegations carried JOIN domains there ON there.id=carried.domain_id
			WHERE carried.role_id=asked.target_role_id AND carried.ended_at IS NULL
			  AND NOT (there.status='active' AND carried.domain_id IN (SELECT id FROM reach WHERE delegation_id IS NULL))))
	), seen AS (
		SELECT asked.id,asked.status,asked.subject_user_id,
			(asked.status='pending' AND asked.requester_user_id<>$1 AND asked.subject_user_id IS DISTINCT FROM $1::uuid
			 AND NOT EXISTS (SELECT 1 FROM approval_decisions decision WHERE decision.access_request_id=asked.id AND decision.approver_user_id=$1)
			 AND asked.id IN (SELECT id FROM approvable)) AS waiting,
			EXISTS (SELECT 1 FROM approval_decisions decision WHERE decision.access_request_id=asked.id AND decision.approver_user_id=$1) AS byme
		FROM asked
		WHERE asked.requester_user_id=$1 OR asked.subject_user_id=$1 OR EXISTS (SELECT 1 FROM owned WHERE domain_id=$2::uuid)
		   OR asked.id IN (SELECT id FROM approvable)
	)`

// requestListFrom joins what a requests list shows and searches to the
// visible requests, for one account when $3 is set.
const requestListFrom = ` FROM seen JOIN access_requests request ON request.id=seen.id
		JOIN users requester ON requester.id=request.requester_user_id
		JOIN users subject ON subject.id=request.subject_user_id
		LEFT JOIN roles role ON role.id=request.target_role_id
		LEFT JOIN groups grp ON grp.id=request.target_group_id
		LEFT JOIN services service ON service.id=request.service_id
		WHERE ($3='' OR seen.subject_user_id::text=$3)`

// requestInView holds for a request in view $4 that matches search $5.
const requestInView = `($4<>'waiting' OR seen.waiting) AND ($4<>'decided' OR seen.status<>'pending')
		AND ($4<>'byme' OR seen.byme) AND ($4<>'pending' OR seen.status='pending')
		AND ($5='' OR strpos(lower(concat_ws(' ',subject.username,subject.display_name,requester.username,requester.display_name,
			COALESCE(role.name,grp.name),COALESCE(role.display_name,grp.display_name),service.name,service.display_name)),lower($5))>0)`

// CountRequests counts the requests userID may see in each view.
func (s *Service) CountRequests(ctx context.Context, userID string, f RequestFilter) (RequestCounts, error) {
	var counts RequestCounts
	err := s.pool.QueryRow(ctx, visibleRequests+` SELECT count(*) FILTER (WHERE seen.waiting),count(*) FILTER (WHERE seen.status<>'pending'),count(*),
			count(*) FILTER (WHERE seen.byme),count(*) FILTER (WHERE seen.status='pending'),count(*) FILTER (WHERE `+requestInView+`)`+requestListFrom,
		userID, RootDomainID, f.SubjectID, f.View, f.Query).Scan(&counts.Waiting, &counts.Decided, &counts.All, &counts.ByMe, &counts.Pending, &counts.Matched)
	return counts, err
}

// ListRequests lists the requests userID may see in the filter's view, newest
// first, with how many each view holds.
func (s *Service) ListRequests(ctx context.Context, userID string, f RequestFilter) ([]RequestRow, RequestCounts, error) {
	counts, err := s.CountRequests(ctx, userID, f)
	if err != nil {
		return nil, counts, err
	}
	rows, err := s.pool.Query(ctx, visibleRequests+` SELECT `+accessRequestColumns+`,subject.display_name,requester.display_name,
			COALESCE(role.display_name,grp.display_name),seen.waiting`+requestListFrom+` AND `+requestInView+`
		ORDER BY request.created_at DESC,request.id DESC OFFSET $6 LIMIT $7`, userID, RootDomainID, f.SubjectID, f.View, f.Query, f.Offset, f.Limit)
	if err != nil {
		return nil, counts, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RequestRow, error) {
		var r RequestRow
		var chosen []string
		err := row.Scan(requestScan(&r.AccessRequest, &chosen, &r.SubjectName, &r.RequesterName, &r.TargetDisplayName, &r.Waiting)...)
		r.finish(chosen)
		return r, err
	})
	return list, counts, err
}

// GetRequestRow is one request with the names the request page shows. It
// does not check who may see it; CanViewAccessRequest does.
func (s *Service) GetRequestRow(ctx context.Context, id string) (RequestRow, error) {
	if !historyCursor.MatchString(id) {
		return RequestRow{}, &AppError{Kind: KindNotFound, Message: "access request was not found"}
	}
	var r RequestRow
	var chosen []string
	err := s.pool.QueryRow(ctx, `SELECT `+accessRequestColumns+`,subject.display_name,requester.display_name,
			COALESCE(role.display_name,grp.display_name)`+accessRequestJoins+` WHERE request.id=$1`, id).Scan(
		requestScan(&r.AccessRequest, &chosen, &r.SubjectName, &r.RequesterName, &r.TargetDisplayName)...)
	r.finish(chosen)
	return r, databaseError(scanNotFound(err, "access request"), "access request")
}

// UserGroupNames are the groups an account has now, by name.
func (s *Service) UserGroupNames(ctx context.Context, userID string) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, effectiveNow+` SELECT grp.name FROM effective_groups JOIN groups grp ON grp.id=effective_groups.group_id
		WHERE effective_groups.user_id=$1::uuid`, userID)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := make(map[string]bool, len(names))
	for _, n := range names {
		out[n] = true
	}
	return out, err
}

// SubjectID is the ID of the account a request is for.
func (r AccessRequest) SubjectID() string { return r.subjectID }

// RequesterID is the ID of the account that asked.
func (r AccessRequest) RequesterID() string { return r.requesterID }
