package application

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// Anyone can request any group or role, for themselves or for someone else.
// An owner of its domain, or of a domain above it, or someone a delegation
// lets approve requests there, says yes or no. Nobody decides their own
// request or access for themselves. A request needs as many approvals as its
// target's request settings said when it was made.

type AccessRequest struct {
	ID                string     `json:"uid"`
	RequesterUsername string     `json:"requester"`
	SubjectUsername   string     `json:"subject"`
	Target            Target     `json:"target"`
	Reason            string     `json:"reason"`
	Status            string     `json:"status"`
	ApprovalsRequired int        `json:"approvals_required"`
	Approvals         int        `json:"approvals"`
	CreatedAt         time.Time  `json:"created_at"`
	ResolvedAt        *time.Time `json:"resolved_at"`
	// Duration is how long it asks for, from the day it is approved: a time
	// limit's code, or "none" for no end.
	Duration string `json:"duration"`
	// KeepLonger asks to keep direct access that has a last day; approving it
	// moves that day.
	KeepLonger bool `json:"keep_longer"`
	// Gives is how long it gives if approved now: the shortest of Duration,
	// each approver's choice, and the target's time limit.
	Gives string `json:"-"`
	// Service is the name of the My account service it was asked through,
	// "" when asked elsewhere; ServiceOffers says whether it still offers the
	// role.
	Service, ServiceDisplayName string `json:"-"`
	ServiceOffers               bool   `json:"-"`
	// EndsOn is the last day its approval gave; nil for no end, or while
	// pending.
	EndsOn    *time.Time `json:"-"`
	TimeLimit string     `json:"-"`
	// HasUntil is the last day of the subject's direct access to the target
	// now; nil when it has none, or they don't have it directly.
	HasUntil    *time.Time `json:"-"`
	requesterID string
	subjectID   string
}

type CreateAccessRequest struct {
	RequesterUserID string
	// SubjectUsername is who gets the access; empty means the requester.
	SubjectUsername        string
	TargetType, TargetName string
	Reason                 string
	// Duration is how long, from approval: a time limit's code or "none".
	// Empty asks for the target's time limit, or no end without one.
	Duration                    string
	IdempotencyKey, RequestHash string
	// OfferedBy is the service a request from My account came through; the
	// role must still be offered there.
	OfferedBy string
}

// DecideAccessRequest approves or rejects. Duration is how long an approval
// gives, which may only shorten what the request gives now; empty keeps it.
// A rejection needs a reason.
type DecideAccessRequest struct {
	RequestID, ApproverUserID, Decision, Reason string
	Duration                                    string
}

type ApprovalDecisionRecord struct {
	ID               string
	ApproverUsername string
	ApproverName     string
	Decision         string
	Reason           string
	// Duration is how long an approval chose to give.
	Duration  string
	CreatedAt time.Time
}

// claimAccessRequestKey serializes submissions that share an idempotency key.
// It returns the existing request ID when the same content was already
// submitted under the key.
func claimAccessRequestKey(ctx context.Context, tx pgx.Tx, requesterID, key, requestHash string) (string, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "access-request:"+requesterID+":"+key); err != nil {
		return "", err
	}
	var existingID, existingHash string
	err := tx.QueryRow(ctx, `SELECT id::text,request_hash FROM access_requests
		WHERE requester_user_id=$1 AND idempotency_key=$2`, requesterID, key).Scan(&existingID, &existingHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if existingHash != requestHash {
		return "", &AppError{Kind: KindIdempotencyReused, Field: "Idempotency-Key", Message: "the idempotency key was already used with different request content"}
	}
	return existingID, nil
}

// RequestsPerHour is how many access requests one person may make in an
// hour, however they ask. Each request emails its approvers, and every
// email shares one queue with password resets.
const RequestsPerHour = 30

func (s *Service) CreateAccessRequest(ctx context.Context, cmd CreateAccessRequest) (AccessRequest, bool, error) {
	if cmd.TargetType != "role" && cmd.TargetType != "group" {
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "target", Message: "target type must be role or group"}
	}
	if err := validateTypedName("target", cmd.TargetName, cmd.TargetType); err != nil {
		return AccessRequest{}, false, err
	}
	if cmd.SubjectUsername != "" {
		if err := validateMachineName("subject", cmd.SubjectUsername); err != nil {
			return AccessRequest{}, false, err
		}
	}
	if cmd.IdempotencyKey == "" {
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "Idempotency-Key", Message: "an idempotency key is required"}
	}
	cmd.Reason = clean(cmd.Reason)
	if utf8.RuneCountInString(cmd.Reason) > 500 {
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "reason", Message: "keep the reason under 500 characters"}
	}
	if cmd.Duration != "" && !validDuration(cmd.Duration) {
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "duration", Message: "duration must be 1w, 1m, 3m, 6m, 1y or none"}
	}
	var out AccessRequest
	replayed := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		existingID, err := claimAccessRequestKey(ctx, tx, cmd.RequesterUserID, cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if existingID != "" {
			replayed = true
			out, err = loadAccessRequest(ctx, tx, existingID)
			return err
		}
		var requesterName, requesterStatus string
		if err := tx.QueryRow(ctx, `SELECT username,status FROM users WHERE id=$1 FOR SHARE`, cmd.RequesterUserID).Scan(&requesterName, &requesterStatus); err != nil {
			return scanNotFound(err, "requester")
		}
		if requesterStatus != "active" {
			return &AppError{Kind: KindForbidden, Message: "the requester must be active"}
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('grant:access-requests-by:'||$1,0))`, cmd.RequesterUserID); err != nil {
			return err
		}
		var recent int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE requester_user_id=$1 AND created_at>clock_timestamp()-interval '1 hour'`,
			cmd.RequesterUserID).Scan(&recent); err != nil {
			return err
		}
		if recent >= RequestsPerHour {
			return &AppError{Kind: KindRateLimited, Message: fmt.Sprintf("%s made %d requests in the last hour; try again later", requesterName, RequestsPerHour)}
		}
		subject := cmd.SubjectUsername
		if subject == "" {
			subject = requesterName
		}
		var subjectID, subjectStatus string
		var breakGlass bool
		if err := tx.QueryRow(ctx, `SELECT id::text,status,is_break_glass FROM users WHERE username=$1 FOR SHARE`, subject).
			Scan(&subjectID, &subjectStatus, &breakGlass); err != nil {
			return scanNotFound(err, "user "+subject)
		}
		if subjectStatus != "active" || breakGlass {
			return &AppError{Kind: KindConflict, Field: "subject", Message: subject + " can't receive access: the user is not active"}
		}
		table, relation, column := "groups", "user_group_memberships", "group_id"
		if cmd.TargetType == "role" {
			table, relation, column = "roles", "user_role_assignments", "role_id"
		}
		var targetID, targetStatus, limit string
		var requestable bool
		var approvals int
		err = tx.QueryRow(ctx, `SELECT id::text,status,requestable,approvals_required,COALESCE(time_limit,'') FROM `+table+` WHERE name=$1 FOR SHARE`, cmd.TargetName).
			Scan(&targetID, &targetStatus, &requestable, &approvals, &limit)
		if err != nil {
			return scanNotFound(err, cmd.TargetType+" "+cmd.TargetName)
		}
		if targetStatus != "active" {
			return &AppError{Kind: KindConflict, Field: "target", Message: cmd.TargetName + " is " + targetStatus}
		}
		if !requestable {
			return &AppError{Kind: KindConflict, Field: "target", Message: cmd.TargetName + " can't be requested"}
		}
		duration := cmd.Duration
		switch {
		case duration == "" && limit != "":
			duration = limit
		case duration == "":
			duration = "none"
		case limit != "" && durationRank(duration) > LimitRank(limit):
			return &AppError{Kind: KindValidation, Field: "duration", Message: cmd.TargetName + " is given for " + LimitLabel(limit) + " at most"}
		}
		if cmd.OfferedBy != "" {
			err := tx.QueryRow(ctx, `SELECT service.id::text FROM services service
				JOIN domains service_domain ON service_domain.id=service.domain_id AND service_domain.status='active'
				JOIN service_roles offered ON offered.service_id=service.id AND offered.role_id=$2
				JOIN roles role ON role.id=offered.role_id JOIN domains role_domain ON role_domain.id=role.domain_id
				WHERE service.id=$1 AND service.status='active' AND $3='role' AND `+inServiceDomain+`
				FOR SHARE OF service,offered`,
				cmd.OfferedBy, targetID, cmd.TargetType).Scan(new(string))
			if errors.Is(err, pgx.ErrNoRows) {
				return &AppError{Kind: KindNotFound, Field: "target", Message: "the service does not offer " + cmd.TargetName}
			}
			if err != nil {
				return databaseError(err, "service")
			}
		}
		// Direct access with a last day can be kept longer; with none, there
		// is nothing to ask for.
		var current *time.Time
		err = tx.QueryRow(ctx, `SELECT ends_on FROM `+relation+` WHERE user_id=$1 AND `+column+`=$2 AND ended_at IS NULL`,
			subjectID, targetID).Scan(&current)
		keep := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if keep && current == nil {
			return &AppError{Kind: KindConflict, Field: "target", Message: subject + " already has " + cmd.TargetName + ", with no end"}
		}
		if keep && !EndsLater(DurationEnd(duration, Today()), current) {
			return &AppError{Kind: KindValidation, Field: "duration", Message: subject + " has " + cmd.TargetName + " until " + dayText(current) + " already; ask for longer"}
		}
		var id string
		err = tx.QueryRow(ctx, `INSERT INTO access_requests(requester_user_id,subject_user_id,target_role_id,target_group_id,
			reason,status,idempotency_key,request_hash,approvals_required,duration,service_id,keep_longer)
			VALUES($1,$2,CASE WHEN $3='role' THEN $4::uuid END,CASE WHEN $3='group' THEN $4::uuid END,$5,'pending',$6,$7,$8,$9,NULLIF($10,'')::uuid,$11)
			RETURNING id::text`, cmd.RequesterUserID, subjectID, cmd.TargetType, targetID, cmd.Reason,
			cmd.IdempotencyKey, cmd.RequestHash, approvals, duration, cmd.OfferedBy, keep).Scan(&id)
		var pgErr interface{ SQLState() string }
		if errors.As(err, &pgErr) && pgErr.SQLState() == "23505" {
			return &AppError{Kind: KindConflict, Field: "target", Message: "a request for " + subject + " to get " + cmd.TargetName + " is already pending"}
		}
		if err != nil {
			return databaseError(err, "access request")
		}
		created := map[string]string{"access_request_id": id, "duration": duration}
		if keep {
			created["keep_longer"] = "true"
		}
		if err := s.recordGeneric(ctx, tx, "access_request.created", created); err != nil {
			return err
		}
		if out, err = loadAccessRequest(ctx, tx, id); err != nil {
			return err
		}
		return s.mailApprovers(ctx, tx, out)
	})
	return out, replayed, err
}

const accessRequestColumns = `request.id::text,requester.username,subject.username,
	CASE WHEN request.target_role_id IS NOT NULL THEN 'role' ELSE 'group' END,
	COALESCE(role.name,grp.name),COALESCE(role.id,grp.id)::text,request.reason,request.status,request.approvals_required,
	(SELECT count(*) FROM approval_decisions decision WHERE decision.access_request_id=request.id AND decision.decision='approve'),
	request.created_at,request.resolved_at,request.requester_user_id::text,request.subject_user_id::text,
	request.duration,request.keep_longer,COALESCE(service.name,''),COALESCE(service.display_name,''),
	EXISTS (SELECT 1 FROM service_roles offered JOIN services still ON still.id=offered.service_id AND still.status='active'
		WHERE offered.service_id=request.service_id AND offered.role_id=request.target_role_id),
	request.ends_on,COALESCE(role.time_limit,grp.time_limit,''),
	ARRAY(SELECT decision.duration FROM approval_decisions decision WHERE decision.access_request_id=request.id AND decision.decision='approve' AND decision.duration IS NOT NULL),
	CASE WHEN request.target_role_id IS NOT NULL
		THEN (SELECT link.ends_on FROM user_role_assignments link WHERE link.user_id=request.subject_user_id AND link.role_id=request.target_role_id AND link.ended_at IS NULL)
		ELSE (SELECT link.ends_on FROM user_group_memberships link WHERE link.user_id=request.subject_user_id AND link.group_id=request.target_group_id AND link.ended_at IS NULL) END`

const accessRequestJoins = ` FROM access_requests request
	JOIN users requester ON requester.id=request.requester_user_id
	JOIN users subject ON subject.id=request.subject_user_id
	LEFT JOIN roles role ON role.id=request.target_role_id
	LEFT JOIN groups grp ON grp.id=request.target_group_id
	LEFT JOIN services service ON service.id=request.service_id`

// requestScan scans accessRequestColumns into r, then the extra columns.
// finish works out Gives once the row is read.
func requestScan(r *AccessRequest, chosen *[]string, extra ...any) []any {
	return append([]any{&r.ID, &r.RequesterUsername, &r.SubjectUsername, &r.Target.Type, &r.Target.Name, &r.Target.UID,
		&r.Reason, &r.Status, &r.ApprovalsRequired, &r.Approvals, &r.CreatedAt, &r.ResolvedAt, &r.requesterID, &r.subjectID,
		&r.Duration, &r.KeepLonger, &r.Service, &r.ServiceDisplayName, &r.ServiceOffers, &r.EndsOn, &r.TimeLimit, chosen, &r.HasUntil}, extra...)
}

// finish sets Gives: the shortest of what was asked, each approval and the
// time limit.
func (r *AccessRequest) finish(chosen []string) {
	r.Gives = r.Duration
	for _, d := range append(chosen, r.TimeLimit) {
		if d != "" {
			r.Gives = shorterDuration(r.Gives, d)
		}
	}
}

func scanAccessRequest(row pgx.Row) (AccessRequest, error) {
	var r AccessRequest
	var chosen []string
	err := row.Scan(requestScan(&r, &chosen)...)
	r.finish(chosen)
	return r, err
}

func loadAccessRequest(ctx context.Context, db queryer, id string) (AccessRequest, error) {
	r, err := scanAccessRequest(db.QueryRow(ctx, `SELECT `+accessRequestColumns+accessRequestJoins+` WHERE request.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, &AppError{Kind: KindNotFound, Message: "access request was not found"}
	}
	return r, databaseError(err, "access request")
}

func (s *Service) FindAccessRequest(ctx context.Context, id string) (AccessRequest, error) {
	return loadAccessRequest(ctx, s.pool, id)
}

// mayApprove reports whether userID may approve requests for the request's
// target, ignoring whether they asked for it themselves. Approving a request
// for a role that carries a delegation gives that delegation's rights, like
// adding the person directly, and takes the same authority.
func mayApprove(ctx context.Context, db queryer, userID string, request AccessRequest) (bool, error) {
	scope, err := scopeOf(ctx, db, request.Target.Type, request.Target.UID)
	if err != nil {
		return false, err
	}
	actions, err := permittedActions(ctx, db, userID, scope)
	if err != nil || !actions[ActionApproveRequests] || request.Target.Type != "role" {
		return actions[ActionApproveRequests], err
	}
	return mayGiveDelegatedRole(ctx, db, userID, request.Target.UID)
}

// CanViewAccessRequest lets the requester, the subject, everyone who may
// approve it, and root owners see a request.
func (s *Service) CanViewAccessRequest(ctx context.Context, requestID, userID string) (bool, error) {
	request, err := loadAccessRequest(ctx, s.pool, requestID)
	if err != nil {
		return false, err
	}
	return s.canView(ctx, request, userID)
}

func (s *Service) canView(ctx context.Context, request AccessRequest, userID string) (bool, error) {
	if request.requesterID == userID || request.subjectID == userID {
		return true, nil
	}
	if ok, err := mayApprove(ctx, s.pool, userID, request); err != nil || ok {
		return ok, err
	}
	actions, err := permittedActions(ctx, s.pool, userID, RootScope())
	return actions[ActionAdministerSystem], err
}

// CanDecideAccessRequest reports whether userID may decide the request now.
func (s *Service) CanDecideAccessRequest(ctx context.Context, requestID, userID string) (bool, error) {
	request, err := loadAccessRequest(ctx, s.pool, requestID)
	if err != nil {
		return false, err
	}
	return s.canDecide(ctx, s.pool, request, userID)
}

func (s *Service) canDecide(ctx context.Context, db queryer, request AccessRequest, userID string) (bool, error) {
	if request.Status != "pending" || request.requesterID == userID || request.subjectID == userID {
		return false, nil
	}
	var decided bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM approval_decisions WHERE access_request_id=$1 AND approver_user_id=$2)`,
		request.ID, userID).Scan(&decided); err != nil || decided {
		return false, err
	}
	return mayApprove(ctx, db, userID, request)
}

// ListVisibleAccessRequestsPage lists the requests userID may see, newest
// first. approvalsOnly keeps only those awaiting userID's decision.
func (s *Service) ListVisibleAccessRequestsPage(ctx context.Context, userID string, page Page, approvalsOnly bool) (PageResult[AccessRequest], error) {
	result := PageResult[AccessRequest]{Values: []AccessRequest{}}
	after := page.After
	for len(result.Values) <= page.Limit {
		rows, err := s.pool.Query(ctx, `SELECT `+accessRequestColumns+accessRequestJoins+`
			WHERE ($1='' OR request.id<NULLIF($1,'')::uuid) AND ($2=false OR request.status='pending')
			ORDER BY request.id DESC LIMIT 200`, after, approvalsOnly)
		if err != nil {
			return result, err
		}
		batch, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AccessRequest, error) { return scanAccessRequest(row) })
		if err != nil {
			return result, err
		}
		for _, request := range batch {
			var keep bool
			if approvalsOnly {
				keep, err = s.canDecide(ctx, s.pool, request, userID)
			} else {
				keep, err = s.canView(ctx, request, userID)
			}
			if err != nil {
				return result, err
			}
			if keep {
				result.Values = append(result.Values, request)
				if len(result.Values) > page.Limit {
					break
				}
			}
		}
		if len(batch) < 200 {
			break
		}
		after = batch[len(batch)-1].ID
	}
	if len(result.Values) > page.Limit {
		result.Values, result.HasMore = result.Values[:page.Limit], true
	}
	return result, nil
}

func (s *Service) ListApprovalDecisions(ctx context.Context, requestID string) ([]ApprovalDecisionRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT decision.id::text,approver.username,approver.display_name,decision.decision,decision.reason,
		COALESCE(decision.duration,''),decision.created_at
		FROM approval_decisions decision JOIN users approver ON approver.id=decision.approver_user_id
		WHERE decision.access_request_id=$1 ORDER BY decision.created_at,decision.id`, requestID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ApprovalDecisionRecord, error) {
		var d ApprovalDecisionRecord
		return d, row.Scan(&d.ID, &d.ApproverUsername, &d.ApproverName, &d.Decision, &d.Reason, &d.Duration, &d.CreatedAt)
	})
}

// DecideAccessRequest records one approval or rejection. A rejection ends
// the request; enough approvals give the subject the access.
func (s *Service) DecideAccessRequest(ctx context.Context, cmd DecideAccessRequest) (AccessRequest, bool, error) {
	if cmd.Decision != "approve" && cmd.Decision != "reject" {
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "decision", Message: "decision must be approve or reject"}
	}
	cmd.Reason = clean(cmd.Reason)
	switch {
	case cmd.Decision == "reject" && cmd.Reason == "":
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "reason", Message: "say why, so they know what to do instead"}
	case utf8.RuneCountInString(cmd.Reason) > 500:
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "reason", Message: "keep the reason under 500 characters"}
	case cmd.Decision == "reject" && cmd.Duration != "":
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "duration", Message: "a rejection gives nothing, so it has no duration"}
	case cmd.Duration != "" && !validDuration(cmd.Duration):
		return AccessRequest{}, false, &AppError{Kind: KindValidation, Field: "duration", Message: "duration must be 1w, 1m, 3m, 6m, 1y or none"}
	}
	var out AccessRequest
	changed := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		// Lock the subject, then the target, then the request: the order in
		// which retiring a user, group, role, or domain takes them.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=(SELECT subject_user_id FROM access_requests WHERE id=$1) FOR SHARE`, cmd.RequestID); err != nil {
			return databaseError(err, "access request")
		}
		for _, target := range []string{"groups WHERE id=(SELECT target_group_id", "roles WHERE id=(SELECT target_role_id"} {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM `+target+` FROM access_requests WHERE id=$1) FOR SHARE`, cmd.RequestID); err != nil {
				return databaseError(err, "access request")
			}
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM access_requests WHERE id=$1 FOR UPDATE`, cmd.RequestID); err != nil {
			return databaseError(err, "access request")
		}
		request, err := loadAccessRequest(ctx, tx, cmd.RequestID)
		if err != nil {
			return err
		}
		out = request
		if request.Status != "pending" {
			return &AppError{Kind: KindConflict, Message: "the request is already " + request.Status}
		}
		switch cmd.ApproverUserID {
		case request.requesterID:
			return &AppError{Kind: KindForbidden, Message: "nobody decides their own request"}
		case request.subjectID:
			return &AppError{Kind: KindForbidden, Message: "nobody decides access for themselves"}
		}
		ok, err := mayApprove(ctx, tx, cmd.ApproverUserID, request)
		if err != nil {
			return err
		}
		if !ok {
			return &AppError{Kind: KindForbidden, Message: "you may not approve requests for " + request.Target.Name}
		}
		// An approver may shorten what the request gives, never lengthen it.
		var duration *string
		if cmd.Decision == "approve" {
			chosen := cmd.Duration
			if chosen == "" {
				chosen = request.Gives
			}
			if durationRank(chosen) > durationRank(request.Gives) {
				return &AppError{Kind: KindValidation, Field: "duration", Message: "you can shorten it, not lengthen it: " + strings.ToLower(DurationLabel(request.Gives)) + " at most"}
			}
			duration = &chosen
		}
		var decisionID string
		err = tx.QueryRow(ctx, `INSERT INTO approval_decisions(access_request_id,approver_user_id,decision,reason,duration)
			VALUES($1,$2,$3,$4,$5) ON CONFLICT (access_request_id,approver_user_id) DO NOTHING RETURNING id::text`,
			request.ID, cmd.ApproverUserID, cmd.Decision, cmd.Reason, duration).Scan(&decisionID)
		if errors.Is(err, pgx.ErrNoRows) {
			return &AppError{Kind: KindConflict, Message: "you already decided this request"}
		}
		if err != nil {
			return databaseError(err, "decision")
		}
		changed = true
		data := map[string]string{"access_request_id": request.ID, "decision": cmd.Decision}
		if duration != nil {
			data["duration"], data["asked"] = *duration, request.Duration
		} else {
			data["reason"] = cmd.Reason
		}
		if err := s.recordGeneric(ctx, tx, "approval_decision.recorded", data); err != nil {
			return err
		}
		if cmd.Decision == "reject" {
			if _, err := tx.Exec(ctx, `UPDATE access_requests SET status='rejected',resolved_at=transaction_timestamp() WHERE id=$1`, request.ID); err != nil {
				return err
			}
			if err := s.recordGeneric(ctx, tx, "access_request.rejected", map[string]string{"access_request_id": request.ID}); err != nil {
				return err
			}
		} else if request.Approvals+1 >= request.ApprovalsRequired {
			// Reloaded, so that what it gives counts this approval.
			if request, err = loadAccessRequest(ctx, tx, request.ID); err != nil {
				return err
			}
			if err := s.activateAccessRequest(ctx, tx, request); err != nil {
				return err
			}
		}
		if out, err = loadAccessRequest(ctx, tx, request.ID); err != nil || out.Status == "pending" {
			return err
		}
		return s.mailDecision(ctx, tx, out)
	})
	return out, changed, err
}

// activateAccessRequest gives the subject the target, after checking both are
// still active.
func (s *Service) activateAccessRequest(ctx context.Context, tx pgx.Tx, request AccessRequest) error {
	table, relation, column, event := "groups", "user_group_memberships", "group_id", "membership"
	if request.Target.Type == "role" {
		table, relation, column, event = "roles", "user_role_assignments", "role_id", "role_assignment"
	}
	var targetStatus, subjectStatus, limit string
	if err := tx.QueryRow(ctx, `SELECT status,COALESCE(time_limit,'') FROM `+table+` WHERE id=$1 FOR SHARE`, request.Target.UID).Scan(&targetStatus, &limit); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT status FROM users WHERE id=$1 FOR SHARE`, request.subjectID).Scan(&subjectStatus); err != nil {
		return err
	}
	if targetStatus != "active" || subjectStatus != "active" {
		return &AppError{Kind: KindConflict, Message: "the user or the " + request.Target.Type + " is no longer active"}
	}
	// What it gives counts from the approval, within the time limit, which
	// may have shortened since it was asked.
	gives := request.Gives
	if limit != "" {
		gives = shorterDuration(gives, limit)
	}
	endsOn := DurationEnd(gives, Today())
	var relationshipID string
	err := tx.QueryRow(ctx, `INSERT INTO `+relation+`(user_id,`+column+`,access_request_id,ends_on,end_set_at,created_by)
		VALUES($1,$2,$3,$4::date,CASE WHEN $4::date IS NULL THEN NULL ELSE transaction_timestamp() END,NULLIF($5,'')::uuid)
		ON CONFLICT (user_id,`+column+`) WHERE ended_at IS NULL DO NOTHING RETURNING id::text`,
		request.subjectID, request.Target.UID, request.ID, endsOn, change.Actor(ctx)).Scan(&relationshipID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return databaseError(err, "relationship")
	}
	// Access they have already keeps its last day, unless the request
	// gives a later one: keeping it longer never shortens it.
	var moved map[string]string
	if relationshipID == "" {
		var id string
		var current *time.Time
		if err := tx.QueryRow(ctx, `SELECT id::text,ends_on FROM `+relation+` WHERE user_id=$1 AND `+column+`=$2 AND ended_at IS NULL FOR UPDATE`,
			request.subjectID, request.Target.UID).Scan(&id, &current); err != nil {
			return databaseError(err, "relationship")
		}
		if current != nil && EndsLater(endsOn, current) {
			if _, err := tx.Exec(ctx, `UPDATE `+relation+` SET ends_on=$2,end_set_at=CASE WHEN $2::date IS NULL THEN NULL ELSE transaction_timestamp() END WHERE id=$1`,
				id, endsOn); err != nil {
				return err
			}
			moved = map[string]string{"user_id": request.subjectID, column: request.Target.UID, "relationship_id": id,
				"ends_on": dayText(endsOn), "previous": dayText(current), "access_request_id": request.ID}
		} else {
			endsOn = current
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE access_requests SET status='approved',resolved_at=transaction_timestamp(),ends_on=$2 WHERE id=$1`, request.ID, endsOn); err != nil {
		return err
	}
	if err := s.recordGeneric(ctx, tx, "access_request.approved", map[string]string{"access_request_id": request.ID, "ends_on": dayText(endsOn)}); err != nil {
		return err
	}
	if moved != nil {
		return s.recordGeneric(ctx, tx, event+".end_changed", moved)
	}
	if relationshipID == "" {
		return nil
	}
	return s.record(ctx, tx, event+".added", map[string]string{"user_id": request.subjectID, column: request.Target.UID, "relationship_id": relationshipID,
		"ends_on": dayText(endsOn)})
}

// CancelAccessRequest withdraws a pending request. The requester and anyone
// who may approve it can cancel it.
func (s *Service) CancelAccessRequest(ctx context.Context, requestID string) (AccessRequest, error) {
	var out AccessRequest
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM access_requests WHERE id=$1 FOR UPDATE`, requestID); err != nil {
			return databaseError(err, "access request")
		}
		request, err := loadAccessRequest(ctx, tx, requestID)
		if err != nil {
			return err
		}
		out = request
		if request.Status != "pending" {
			return &AppError{Kind: KindConflict, Message: "the request is already " + request.Status}
		}
		reason := "cancelled"
		if actor := change.Actor(ctx); actor == request.requesterID {
			reason = "withdrawn"
		} else if actor != "" {
			ok, err := mayApprove(ctx, tx, actor, request)
			if err != nil {
				return err
			}
			if !ok {
				return &AppError{Kind: KindForbidden, Message: "only the requester or an approver can cancel this request"}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE access_requests SET status='cancelled',resolved_at=transaction_timestamp() WHERE id=$1`, requestID); err != nil {
			return err
		}
		if err := s.recordGeneric(ctx, tx, "access_request.cancelled", map[string]string{"access_request_id": requestID, "reason": reason}); err != nil {
			return err
		}
		out, err = loadAccessRequest(ctx, tx, requestID)
		return err
	})
	return out, err
}

// cancelPendingAccessRequests cancels the pending requests of a user, group,
// or role that is disabled or retired.
func (s *Service) cancelPendingAccessRequests(ctx context.Context, tx pgx.Tx, resource, id string) error {
	query := `UPDATE access_requests SET status='cancelled',resolved_at=transaction_timestamp()
		WHERE subject_user_id=$1 AND status='pending' RETURNING id::text`
	reason := "subject_unavailable"
	switch resource {
	case "role":
		query = `UPDATE access_requests SET status='cancelled',resolved_at=transaction_timestamp()
			WHERE target_role_id=$1 AND status='pending' RETURNING id::text`
		reason = "target_unavailable"
	case "group":
		query = `UPDATE access_requests SET status='cancelled',resolved_at=transaction_timestamp()
			WHERE target_group_id=$1 AND status='pending' RETURNING id::text`
		reason = "target_unavailable"
	}
	rows, err := tx.Query(ctx, query, id)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, requestID := range ids {
		if err := s.recordGeneric(ctx, tx, "access_request.cancelled", map[string]string{"access_request_id": requestID, "reason": reason}); err != nil {
			return err
		}
	}
	return nil
}

// PendingRequestCount counts requests waiting for a decision.
func (s *Service) PendingRequestCount(ctx context.Context) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE status='pending'`).Scan(&count)
	return count, err
}
