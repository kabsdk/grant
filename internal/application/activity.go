package application

import (
	"context"
	"strings"
	"time"

	"grant/internal/clock"
)

// Activity is the whole history in one list, for root owners. A change that
// several items share is one line.

// The kinds Activity filters by. A final approval is a request and also gives
// access at that moment, so it counts for both.
const (
	ActivityAccess   = "access"
	ActivityRequests = "requests"
	ActivityAccounts = "accounts"
	ActivityCatalog  = "catalog"
	ActivitySignIns  = "sign-ins"
	ActivityMail     = "mail"
)

// ActivityKinds lists them in the order the page offers them.
var ActivityKinds = []string{ActivityAccess, ActivityRequests, ActivityAccounts, ActivityCatalog, ActivityMail, ActivitySignIns}

// ActivityWindows are the periods Activity offers, newest first; "all" is everything.
var ActivityWindows = []string{"today", "yesterday", "7d", "30d", "all"}

// activityKinds says which kinds an event type counts for. Sign-ins aren't
// changes: only the sign-ins filter shows them.
func activityKinds(eventType string) []string {
	has := func(prefixes ...string) bool {
		for _, prefix := range prefixes {
			if strings.HasPrefix(eventType, prefix) {
				return true
			}
		}
		return false
	}
	switch {
	case eventType == "access_request.approved":
		return []string{ActivityRequests, ActivityAccess}
	case has("access_request.", "approval_decision."):
		return []string{ActivityRequests}
	case has("membership.", "role_assignment."):
		return []string{ActivityAccess}
	case has("access_reminder."):
		return []string{ActivityMail}
	case SignInEvent(eventType):
		return []string{ActivitySignIns}
	case has("user.", "api_token.", "directory_password.", "service_password.", "oidc_identity.", "account_", "person_password_policy.", "sign_in."):
		return []string{ActivityAccounts}
	case has("group.", "role.", "domain.", "domain_owner.", "delegation.", "group_grant.", "role_group_grant.", "service.", "group_password_reset.", "time_limit."):
		return []string{ActivityCatalog}
	}
	return nil
}

// countsFor says whether an event type belongs in a kind's list; kind ""
// is every change.
func countsFor(eventType, kind string) bool {
	kinds := activityKinds(eventType)
	if kind == "" {
		return len(kinds) == 0 || kinds[0] != ActivitySignIns
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// ActivityFilter narrows Activity. Window is one of ActivityWindows, Kind one
// of ActivityKinds or "" for every change, Actor a username, and Text matches
// the names of the people and things involved and of whoever did it.
type ActivityFilter struct {
	Window, Kind, Actor, Text string
	Offset, Limit             int
}

// ActivityPage is a page of Activity, how many changes match, and the counts
// the filter offers: Counts[window][kind], kind "" being every change. The
// counts heed the actor and the text, not the window or the kind.
type ActivityPage struct {
	Events []HistoryEvent
	Total  int
	Counts map[string]map[string]int
}

// activityWhere narrows audit events by actor and text; $1 is the username
// and $2 the text's LIKE pattern.
const activityWhere = `($1='' OR actor.username=$1)
	AND ($2='%%' OR lower(COALESCE(actor.username,'')) LIKE $2 OR lower(COALESCE(actor.display_name,'')) LIKE $2
		OR EXISTS (SELECT 1 FROM audit_event_entities entity WHERE entity.audit_event_id=event.id
			AND (lower(entity.canonical_name) LIKE $2 OR lower(entity.display_name) LIKE $2)))`

// ListActivity is one page of Activity, newest first.
func (s *Service) ListActivity(ctx context.Context, f ActivityFilter) (ActivityPage, error) {
	out := ActivityPage{Counts: map[string]map[string]int{}}
	if f.Window == "" {
		f.Window = "all"
	}
	if !validActivity(f) {
		return out, &AppError{Kind: KindValidation, Message: "unknown period or kind of change"}
	}
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err != nil {
		return out, err
	}
	// Days start at midnight in time_zone, as people count them.
	now := time.Now().In(clock.Zone())
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, clock.Zone())
	starts := map[string]time.Time{"today": today, "yesterday": today.AddDate(0, 0, -1), "7d": today.AddDate(0, 0, -6), "30d": today.AddDate(0, 0, -29)}
	pattern := likePattern(f.Text)
	rows, err := s.pool.Query(ctx, `SELECT event.event_type,
			count(*) FILTER (WHERE event.occurred_at>=$3),
			count(*) FILTER (WHERE event.occurred_at>=$4 AND event.occurred_at<$3),
			count(*) FILTER (WHERE event.occurred_at>=$5),
			count(*) FILTER (WHERE event.occurred_at>=$6),
			count(*)
		FROM audit_events event LEFT JOIN users actor ON actor.id=event.actor_user_id
		WHERE `+activityWhere+` GROUP BY event.event_type`,
		f.Actor, pattern, starts["today"], starts["yesterday"], starts["7d"], starts["30d"])
	if err != nil {
		return out, databaseError(err, "activity")
	}
	for _, window := range ActivityWindows {
		out.Counts[window] = map[string]int{}
	}
	var types []string
	for rows.Next() {
		var eventType string
		n := make([]int, len(ActivityWindows))
		if err := rows.Scan(&eventType, &n[0], &n[1], &n[2], &n[3], &n[4]); err != nil {
			rows.Close()
			return out, err
		}
		for i, window := range ActivityWindows {
			for _, kind := range append([]string{""}, ActivityKinds...) {
				if countsFor(eventType, kind) {
					out.Counts[window][kind] += n[i]
				}
			}
		}
		if countsFor(eventType, f.Kind) {
			types = append(types, eventType)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.Total = out.Counts[f.Window][f.Kind]
	if len(types) == 0 || f.Offset >= out.Total {
		out.Events = []HistoryEvent{}
		return out, nil
	}
	var since, until *time.Time
	switch f.Window {
	case "all":
	case "yesterday":
		start, end := starts["yesterday"], starts["today"]
		since, until = &start, &end
	default:
		start := starts[f.Window]
		since = &start
	}
	query := `WITH selected AS (
		SELECT event.id,event.event_type,event.occurred_at,event.source,event.actor_user_id,event.payload,
			event.credential_type,event.credential_id
		FROM audit_events event LEFT JOIN users actor ON actor.id=event.actor_user_id
		WHERE ` + activityWhere + `
		  AND event.event_type=ANY($3) AND ($4::timestamptz IS NULL OR event.occurred_at>=$4) AND ($5::timestamptz IS NULL OR event.occurred_at<$5)
		ORDER BY event.id DESC OFFSET $6 LIMIT $7
	)
` + historyEventColumns
	list, err := s.pool.Query(ctx, query, f.Actor, pattern, types, since, until, f.Offset, f.Limit)
	if err != nil {
		return out, databaseError(err, "activity")
	}
	defer list.Close()
	page, err := collectHistoryRows(list, f.Limit)
	out.Events = page.Values
	return out, err
}

func validActivity(f ActivityFilter) bool {
	if f.Limit < 1 || f.Limit > 200 || f.Offset < 0 {
		return false
	}
	window, kind := false, f.Kind == ""
	for _, w := range ActivityWindows {
		window = window || w == f.Window
	}
	for _, k := range ActivityKinds {
		kind = kind || k == f.Kind
	}
	return window && kind
}

// SignInEvent says whether an event is a sign-in: a browser session made,
// renewed or ended, or a refused sign-in. The database's
// grant_sign_in_event, which history retention deletes by, says the same.
func SignInEvent(eventType string) bool {
	return strings.HasPrefix(eventType, "web_session.") || strings.HasPrefix(eventType, "account_session.") ||
		strings.HasSuffix(eventType, "_login.failed") || eventType == "oidc_identity.mismatch"
}

// notSignIn leaves sign-ins out.
const notSignIn = `NOT grant_sign_in_event(event.event_type)`

// RecentChanges is the newest changes, sign-ins left out, for Home.
func (s *Service) RecentChanges(ctx context.Context, limit int) ([]HistoryEvent, error) {
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `WITH selected AS (
		SELECT event.id,event.event_type,event.occurred_at,event.source,event.actor_user_id,event.payload,
			event.credential_type,event.credential_id
		FROM audit_events event WHERE `+notSignIn+`
		ORDER BY event.id DESC LIMIT $1
	)
`+historyEventColumns, limit)
	if err != nil {
		return nil, databaseError(err, "activity")
	}
	defer rows.Close()
	page, err := collectHistoryRows(rows, limit)
	return page.Values, err
}
