package application

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// requestMailLimit is the most approvers one request is emailed to.
const requestMailLimit = 10

// requestApprovers lists the people who may approve a request's target, each
// with how many domains up from the target's domain their authority sits:
// owners of the domain or one above it, and holders of a role with an
// approve_requests delegation there that covers the target. Owners come
// before delegates at the same level. mayApprove still decides each one.
const requestApprovers = `WITH RECURSIVE chain(id,parent_id,depth) AS (
		SELECT id,parent_id,0 FROM domains WHERE id=$1 AND status='active'
		UNION ALL
		SELECT parent.id,parent.parent_id,chain.depth+1 FROM domains parent JOIN chain ON parent.id=chain.parent_id
	), candidates(user_id,depth,owner) AS (
		SELECT owner.user_id,chain.depth,true FROM domain_owners owner JOIN chain ON chain.id=owner.domain_id WHERE owner.ended_at IS NULL
		UNION ALL
		SELECT holder.user_id,chain.depth,false FROM delegations delegation JOIN chain ON chain.id=delegation.domain_id
		JOIN role_holders holder ON holder.role_id=delegation.role_id
		JOIN roles role ON role.id=delegation.role_id AND role.status='active'
		WHERE delegation.ended_at IS NULL AND '` + ActionApproveRequests + `'=ANY(delegation.actions)
		  AND (NOT EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=delegation.id)
			OR EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=delegation.id
				AND (target.group_id=$2::uuid OR target.role_id=$3::uuid)))
	)
	SELECT person.id::text,min(candidates.depth) AS depth FROM candidates
	JOIN users person ON person.id=candidates.user_id AND person.kind='person' AND person.status='active' AND NOT person.is_break_glass
	WHERE person.id<>$4::uuid AND person.id<>$5::uuid
	GROUP BY person.id,person.username ORDER BY depth,bool_or(candidates.owner) DESC,person.username`

// mailApprovers emails a new request to its nearest approvers: from the
// target's domain upward, the first level where someone who may decide it
// has a confirmed address. Each gets one email, at most requestMailLimit
// of them.
func (s *Service) mailApprovers(ctx context.Context, tx pgx.Tx, request AccessRequest) error {
	if s.accessNotices == nil {
		return nil
	}
	scope, err := scopeOf(ctx, tx, request.Target.Type, request.Target.UID)
	if err != nil {
		return err
	}
	var groupID, roleID *string
	if request.Target.Type == "role" {
		roleID = &request.Target.UID
	} else {
		groupID = &request.Target.UID
	}
	rows, err := tx.Query(ctx, requestApprovers, scope.DomainID, groupID, roleID, request.requesterID, request.subjectID)
	if err != nil {
		return err
	}
	type candidate struct {
		id    string
		depth int
	}
	candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (candidate, error) {
		var c candidate
		return c, row.Scan(&c.id, &c.depth)
	})
	if err != nil {
		return err
	}
	sent, level := 0, -1
	for _, c := range candidates {
		if sent > 0 && c.depth != level || sent == requestMailLimit {
			break
		}
		if ok, err := mayApprove(ctx, tx, c.id, request); err != nil || !ok {
			if err != nil {
				return err
			}
			continue
		}
		queued, err := s.queueRequestNotice(ctx, tx, request.ID, c.id, "waiting")
		if err != nil {
			return err
		}
		if queued {
			sent, level = sent+1, c.depth
		}
	}
	return nil
}

// mailDecision emails the requester that their request was approved or
// rejected.
func (s *Service) mailDecision(ctx context.Context, tx pgx.Tx, request AccessRequest) error {
	if s.accessNotices == nil {
		return nil
	}
	_, err := s.queueRequestNotice(ctx, tx, request.ID, request.requesterID, "decided")
	return err
}

func (s *Service) queueRequestNotice(ctx context.Context, tx pgx.Tx, requestID, userID, kind string) (bool, error) {
	workflow, err := s.accessNotices.QueueRequestNotice(ctx, tx, userID, kind)
	if err != nil || workflow == "" {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO request_notices(access_request_id,user_id,kind,workflow_id) VALUES($1,$2,$3,$4)`,
		requestID, userID, kind, workflow)
	return err == nil, err
}

// RequesterTold reports whether the requester of a request is emailed its
// decision: mail is set up and they are an active person with a confirmed
// address, as mailDecision needs.
func (s *Service) RequesterTold(ctx context.Context, requesterID string) (bool, error) {
	if s.accessNotices == nil {
		return false, nil
	}
	var told bool
	err := s.pool.QueryRow(ctx, `SELECT u.email<>'' AND COALESCE(st.verified_email_version=st.email_version,false)
		FROM users u JOIN account_security_state st ON st.user_id=u.id WHERE u.id=$1 AND u.status='active' AND u.kind='person'`, requesterID).Scan(&told)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return told, err
}

// DecidedNotice is what a decision did, for the page after it: names and the
// last day as that page shows them, EndsOn "" for no end.
type DecidedNotice struct {
	Status, Subject, Target, Requester, EndsOn string
	// Keep is a request to keep access longer; Told says the requester is
	// emailed a rejection's reason; StillNeeds is how many more approvals a
	// pending request needs.
	Keep, Told bool
	StillNeeds int
}

func (n DecidedNotice) String() string {
	switch {
	case n.Status == "approved" && n.Keep && n.EndsOn != "":
		return "Approved. " + n.Subject + " keeps " + n.Target + " until " + n.EndsOn + "."
	case n.Status == "approved" && n.EndsOn != "":
		return "Approved. " + n.Subject + " has " + n.Target + " until " + n.EndsOn + "."
	case n.Status == "approved":
		return "Approved. " + n.Subject + " has " + n.Target + " now, with no end."
	case n.Status == "rejected" && n.Told:
		return "Rejected. " + n.Requester + " is told why."
	case n.Status == "rejected":
		return "Rejected."
	case n.Status == "pending" && n.StillNeeds == 1:
		return "Approved. It still needs 1 more approval."
	case n.Status == "pending":
		return "Approved. It still needs " + strconv.Itoa(n.StillNeeds) + " more approvals."
	}
	return "Decided."
}
