package application

import (
	"context"
	"errors"
	"grant/internal/clock"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Access can end by itself. A group or role may have a time limit: the
// longest anyone may have it directly or through a request. A direct
// membership or role assignment may have a last day, after which Grant ends
// it; days are UTC days. Through another group or role, access lasts as long
// as that does, so only direct memberships and role assignments have ends.

// TimeLimits are the time limits a group or role may have, shortest first.
var TimeLimits = []string{"1w", "1m", "3m", "6m", "1y"}

var limitLabels = map[string]string{"1w": "1 week", "1m": "1 month", "3m": "3 months", "6m": "6 months", "1y": "1 year"}

var limitMonths = map[string]int{"1m": 1, "3m": 3, "6m": 6, "1y": 12}

// LimitLabel says a time limit in words, such as "3 months".
func LimitLabel(limit string) string { return limitLabels[limit] }

// LimitRank orders time limits, shortest first; no limit is the longest.
func LimitRank(limit string) int {
	if i := slices.Index(TimeLimits, limit); i >= 0 {
		return i
	}
	return len(TimeLimits)
}

// durationRank orders a request's durations like time limits: "none", no
// end, is the longest.
func durationRank(d string) int {
	if d == "none" {
		return LimitRank("")
	}
	return LimitRank(d)
}

// shorterDuration is the shorter of two durations.
func shorterDuration(a, b string) string {
	if durationRank(b) < durationRank(a) {
		return b
	}
	return a
}

// DurationEnd is the last day a duration gives from day; nil for "none".
func DurationEnd(d string, from time.Time) *time.Time {
	if d == "none" || d == "" {
		return nil
	}
	end := LimitEnd(d, from)
	return &end
}

// DurationLabel says a request's duration in words: "3 months", "No end".
func DurationLabel(d string) string {
	if d == "none" {
		return "No end"
	}
	return LimitLabel(d)
}

// DurationChoices are the durations someone may ask for under a time limit,
// shortest first, and the one to offer first: the limit, or 3 months without
// one. "none" is a choice only without a limit. To keep access that lasts
// until held, only durations from today that end later are choices.
func DurationChoices(limit string, held *time.Time) ([]string, string) {
	var out []string
	for _, d := range append(slices.Clone(TimeLimits), "none") {
		if durationRank(d) <= LimitRank(limit) && (held == nil || EndsLater(DurationEnd(d, Today()), held)) {
			out = append(out, d)
		}
	}
	initial := limit
	if initial == "" {
		initial = "3m"
	}
	if len(out) > 0 && !slices.Contains(out, initial) {
		initial = out[0]
	}
	return out, initial
}

// validDuration says whether d is a request's duration.
func validDuration(d string) bool { return d == "none" || limitLabels[d] != "" }

func validateTimeLimit(limit string) error {
	if limit == "" || limitLabels[limit] != "" {
		return nil
	}
	return &AppError{Kind: KindValidation, Field: "time_limit", Message: "time_limit must be 1w, 1m, 3m, 6m or 1y, or empty for none"}
}

// date is the day d already names, as midnight UTC. Days from a form or the
// database are dates, not moments: moving them into time_zone would put them
// a day early west of UTC.
func date(d time.Time) time.Time {
	y, m, day := d.Date()
	return time.Date(y, m, day, 0, 0, 0, 0, time.UTC)
}

// Today is the current day in time_zone, as midnight UTC of that date. It is
// the one place a moment becomes a day.
func Today() time.Time { return date(time.Now().In(clock.Zone())) }

// LimitEnd is the last day of access given on the day from for a time limit: a
// week later, or the same day of a later month, the month's last day when it
// is shorter.
func LimitEnd(limit string, from time.Time) time.Time {
	from = date(from)
	if limit == "1w" {
		return from.AddDate(0, 0, 7)
	}
	first := time.Date(from.Year(), from.Month()+time.Month(limitMonths[limit]), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1).Day()
	return time.Date(first.Year(), first.Month(), min(from.Day(), last), 0, 0, 0, 0, time.UTC)
}

func dayText(day *time.Time) string {
	if day == nil {
		return ""
	}
	return day.Format(time.DateOnly)
}

func dayPointer(day *time.Time) *time.Time {
	if day == nil {
		return nil
	}
	value := date(*day)
	return &value
}

// EndsLater reports whether end a is later than end b; nil is no end, the
// latest.
func EndsLater(a, b *time.Time) bool {
	switch {
	case a == nil:
		return b != nil
	case b == nil:
		return false
	default:
		return a.After(*b)
	}
}

func sameEnd(a, b *time.Time) bool { return !EndsLater(a, b) && !EndsLater(b, a) }

// checkEnd checks the last day of something named name: after today, and with
// a time limit, no later than the limit from today. nil, no end, needs no limit.
func checkEnd(name, limit string, endsOn *time.Time, today time.Time) error {
	if endsOn == nil {
		if limit != "" {
			return &AppError{Kind: KindValidation, Field: "ends_on", Message: name + " has a time limit of " + LimitLabel(limit) + ", so it needs a last day"}
		}
		return nil
	}
	if !endsOn.After(today) {
		return &AppError{Kind: KindValidation, Field: "ends_on", Message: "the last day must be after today"}
	}
	if latest := LimitEnd(limit, today); limit != "" && endsOn.After(latest) {
		return &AppError{Kind: KindValidation, Field: "ends_on", Message: name + " is given for " + LimitLabel(limit) + " at most: until " + dayText(&latest) + " at the latest"}
	}
	return nil
}

// chooseEnd is the last day of a new membership or role assignment: the one
// asked for, or the time limit from today.
func chooseEnd(name, limit string, asked *time.Time, today time.Time) (*time.Time, error) {
	if asked == nil && limit != "" {
		end := LimitEnd(limit, today)
		return &end, nil
	}
	asked = dayPointer(asked)
	return asked, checkEnd(name, limit, asked, today)
}

// accessSpec is the membership or role assignment of a user in a group or role.
func accessSpec(kind, userID, targetID string) (relationSpec, error) {
	switch kind {
	case "group":
		return membershipSpec(userID, "", targetID, ""), nil
	case "role":
		return assignmentSpec(userID, "", targetID, ""), nil
	}
	return relationSpec{}, &AppError{Kind: KindValidation, Field: "kind", Message: "kind must be group or role"}
}

// AccessEnd changes when a direct membership or role assignment ends.
type AccessEnd struct {
	UserID string
	// Kind is "group" or "role", and TargetID its ID.
	Kind, TargetID string
	// EndsOn is the new last day. nil is no end, which a group or role with a
	// time limit doesn't allow.
	EndsOn *time.Time
}

// SetAccessEnd changes the last day of what a user was given directly.
// Whoever may manage the members may move it earlier, or later within the
// time limit; for a group or role that takes requests only, later only
// through a request. It reports whether the end changed.
func (s *Service) SetAccessEnd(ctx context.Context, cmd AccessEnd) (bool, error) {
	spec, err := accessSpec(cmd.Kind, cmd.UserID, cmd.TargetID)
	if err != nil {
		return false, err
	}
	changed := false
	err = s.transact(ctx, func(tx pgx.Tx) error {
		if err := authorizeRelation(ctx, tx, spec, cmd.UserID, cmd.TargetID); err != nil {
			return err
		}
		target, err := loadTargetSettings(ctx, tx, spec.rightTable, spec.rightKind, cmd.TargetID)
		if err != nil {
			return err
		}
		var id string
		var current *time.Time
		err = tx.QueryRow(ctx, `SELECT id::text,ends_on FROM `+spec.table+` WHERE user_id=$1 AND `+spec.rightColumn+`=$2 AND ended_at IS NULL FOR UPDATE`,
			cmd.UserID, cmd.TargetID).Scan(&id, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return &AppError{Kind: KindNotFound, Message: "they don't have " + target.name + " directly"}
		}
		if err != nil {
			return databaseError(err, "relationship")
		}
		next := dayPointer(cmd.EndsOn)
		if sameEnd(current, next) {
			return nil
		}
		if err := checkEnd(target.name, target.timeLimit, next, Today()); err != nil {
			return err
		}
		if !target.directAdd && EndsLater(next, current) {
			return &AppError{Kind: KindGoverned, Message: target.name + " takes requests only; keeping it longer takes a request"}
		}
		// Keeping one's own access longer is giving it to oneself.
		self := false
		if EndsLater(next, current) {
			if self, err = selfGiven(ctx, tx, cmd.UserID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE `+spec.table+` SET ends_on=$2::date,
			end_set_at=CASE WHEN $2::date IS NULL THEN NULL ELSE transaction_timestamp() END WHERE id=$1`, id, next); err != nil {
			return databaseError(err, "relationship")
		}
		changed = true
		data := map[string]string{"user_id": cmd.UserID, spec.rightColumn: cmd.TargetID,
			"relationship_id": id, "ends_on": dayText(next), "previous": dayText(current)}
		if self {
			data["self_given"] = "true"
		}
		return s.recordGeneric(ctx, tx, spec.eventPrefix+".end_changed", data)
	})
	return changed, err
}

// changeTimeLimit records a new time limit and, when it is shorter, moves the
// end of longer direct memberships or assignments to it.
func (s *Service) changeTimeLimit(ctx context.Context, tx pgx.Tx, kind, id, previous, next string) error {
	if previous == next {
		return nil
	}
	if err := s.recordGeneric(ctx, tx, "time_limit.changed", map[string]string{kind + "_id": id, "time_limit": next, "previous": previous}); err != nil {
		return err
	}
	if next == "" || LimitRank(next) >= LimitRank(previous) {
		return nil
	}
	spec, err := accessSpec(kind, "", id)
	if err != nil {
		return err
	}
	latest := LimitEnd(next, Today())
	rows, err := tx.Query(ctx, `WITH longer AS (
			SELECT id,ends_on FROM `+spec.table+` WHERE `+spec.rightColumn+`=$1 AND ended_at IS NULL AND (ends_on IS NULL OR ends_on>$2) FOR UPDATE
		)
		UPDATE `+spec.table+` link SET ends_on=$2,end_set_at=transaction_timestamp() FROM longer WHERE link.id=longer.id
		RETURNING link.id::text,link.user_id::text,longer.ends_on`, id, latest)
	if err != nil {
		return databaseError(err, kind)
	}
	type moved struct {
		id, userID string
		previous   *time.Time
	}
	var all []moved
	for rows.Next() {
		var m moved
		if err := rows.Scan(&m.id, &m.userID, &m.previous); err != nil {
			rows.Close()
			return err
		}
		all = append(all, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, m := range all {
		if err := s.recordGeneric(ctx, tx, spec.eventPrefix+".end_changed", map[string]string{"user_id": m.userID, spec.rightColumn: id,
			"relationship_id": m.id, "ends_on": dayText(&latest), "previous": dayText(m.previous), "because": "time_limit"}); err != nil {
			return err
		}
	}
	return nil
}

// LongerThanLimit is who has a group or role directly for longer than a time
// limit from today, or with no end: whose end that limit would move.
type LongerThanLimit struct {
	Accounts int
	// Services are the first service accounts among them, by name, and
	// ServiceCount how many there are: they get no reminder email.
	Services     []string
	ServiceCount int
}

// AccountsOverLimit says whose direct access a new time limit would shorten.
func (s *Service) AccountsOverLimit(ctx context.Context, kind, id, limit string) (LongerThanLimit, error) {
	var out LongerThanLimit
	spec, err := accessSpec(kind, "", id)
	if err != nil {
		return out, err
	}
	if err := validateTimeLimit(limit); err != nil || limit == "" {
		return out, err
	}
	if err := authorizeObject(ctx, s.pool, ActionManageCatalog, kind, id); err != nil {
		return out, err
	}
	err = s.pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE member.kind='service'),
			COALESCE((array_agg(member.username ORDER BY member.username) FILTER (WHERE member.kind='service'))[1:8],ARRAY[]::text[])
		FROM `+spec.table+` link JOIN users member ON member.id=link.user_id
		WHERE link.`+spec.rightColumn+`=$1 AND link.ended_at IS NULL AND (link.ends_on IS NULL OR link.ends_on>$2)`,
		id, LimitEnd(limit, Today())).Scan(&out.Accounts, &out.ServiceCount, &out.Services)
	return out, databaseError(err, kind)
}

// Giver is a group or role that gives a group, with its time limit.
type Giver struct {
	Kind, Name, TimeLimit string
}

// LongerGivers are the groups and roles that give a group, directly or
// through groups that include it, for longer than limit: with a longer time
// limit or none. A time limit covers direct members and requests only, so
// through these the group lasts longer.
func (s *Service) LongerGivers(ctx context.Context, groupID, limit string) ([]Giver, error) {
	if limit == "" {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE up(group_id) AS (
			SELECT $1::uuid
			UNION
			SELECT edge.source_group_id FROM up JOIN group_grants edge ON edge.granted_group_id=up.group_id AND edge.ended_at IS NULL
			JOIN groups source ON source.id=edge.source_group_id AND source.status='active'
		)
		SELECT 'group',grp.name,COALESCE(grp.time_limit,'') FROM up JOIN groups grp ON grp.id=up.group_id WHERE up.group_id<>$1::uuid
		UNION
		SELECT 'role',role.name,COALESCE(role.time_limit,'') FROM up
		JOIN role_group_grants edge ON edge.granted_group_id=up.group_id AND edge.ended_at IS NULL
		JOIN roles role ON role.id=edge.source_role_id AND role.status='active'
		ORDER BY 1 DESC,2`, groupID)
	if err != nil {
		return nil, databaseError(err, "group")
	}
	defer rows.Close()
	var out []Giver
	for rows.Next() {
		var g Giver
		if err := rows.Scan(&g.Kind, &g.Name, &g.TimeLimit); err != nil {
			return nil, err
		}
		if LimitRank(g.TimeLimit) > LimitRank(limit) {
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// EndExpiredAccess ends the memberships and role assignments whose last day
// has passed, and reports how many it ended. Grant's worker runs it.
func (s *Service) EndExpiredAccess(ctx context.Context) (int, error) {
	total := 0
	for _, spec := range []relationSpec{membershipSpec("", "", "", ""), assignmentSpec("", "", "", "")} {
		for {
			n, err := s.endExpired(ctx, spec, 500)
			total += n
			if err != nil {
				return total, err
			}
			if n < 500 {
				break
			}
		}
	}
	return total, nil
}

// endExpired ends up to limit expired relationships of one kind in one
// transaction.
func (s *Service) endExpired(ctx context.Context, spec relationSpec, limit int) (int, error) {
	n := 0
	err := s.transact(ctx, func(tx pgx.Tx) error {
		n = 0
		rows, err := tx.Query(ctx, `UPDATE `+spec.table+` SET ended_at=transaction_timestamp()
			WHERE id IN (SELECT id FROM `+spec.table+` WHERE ended_at IS NULL AND ends_on<$1 ORDER BY ends_on,id LIMIT $2 FOR UPDATE SKIP LOCKED)
			RETURNING id::text,user_id::text,`+spec.rightColumn+`::text,ends_on`, Today(), limit)
		if err != nil {
			return err
		}
		type ended struct {
			id, userID, targetID string
			endsOn               time.Time
		}
		var all []ended
		for rows.Next() {
			var e ended
			if err := rows.Scan(&e.id, &e.userID, &e.targetID, &e.endsOn); err != nil {
				rows.Close()
				return err
			}
			all = append(all, e)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, e := range all {
			if err := s.record(ctx, tx, spec.eventPrefix+".expired", map[string]string{"user_id": e.userID, spec.rightColumn: e.targetID,
				"relationship_id": e.id, "ends_on": dayText(&e.endsOn)}); err != nil {
				return err
			}
		}
		n = len(all)
		return nil
	})
	return n, err
}

// AccessWay is one way an account has a group. Path runs from the account to
// the group, with the type of each step in PathTypes. EndsOn is when this way
// ends, nil for never: the end of the membership or role assignment it starts
// with. GivenAt and GivenBy say when that was given and by whom; GivenBy is
// empty when Grant doesn't know, and both are empty for r_iam_user, which
// everyone has.
type AccessWay struct {
	Path, PathTypes []string
	EndsOn          *time.Time
	GivenAt         *time.Time
	GivenBy         string
	Everyone        bool
}

// GroupAccess is a group an account has and every way it has it. The first
// way decides when it ends: the latest end, then the shortest way.
type GroupAccess struct {
	ID, Name string
	Ways     []AccessWay
}

// EndsOn is when the account loses the group, nil for never.
func (g GroupAccess) EndsOn() *time.Time { return g.Ways[0].EndsOn }

// RoleEnd reports whether the account holds the role directly, and its last
// day there, nil for no end.
func (s *Service) RoleEnd(ctx context.Context, userID, roleID string) (bool, *time.Time, error) {
	var ends *time.Time
	err := s.pool.QueryRow(ctx, `SELECT ends_on FROM user_role_assignments WHERE user_id=$1 AND role_id=$2 AND ended_at IS NULL`, userID, roleID).Scan(&ends)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, databaseError(err, "role")
	}
	return true, ends, nil
}

// UserGroupAccess lists every group an active account has, by name, each with
// every way it has it. groupID narrows it to one group.
func (s *Service) UserGroupAccess(ctx context.Context, userID, groupID string) ([]GroupAccess, error) {
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE member AS (
			SELECT id,username FROM users WHERE id=$1 AND status='active'
		), seeds(group_id,names,types,visited,ends_on,given_at,given_by,everyone) AS (
			SELECT grp.id,ARRAY[grp.name],ARRAY['group'],ARRAY[grp.id],link.ends_on,link.created_at,link.created_by,false
			FROM member JOIN user_group_memberships link ON link.user_id=member.id AND link.ended_at IS NULL
			JOIN groups grp ON grp.id=link.group_id AND grp.status='active'
			UNION ALL
			SELECT grp.id,ARRAY[role.name,grp.name],ARRAY['role','group'],ARRAY[grp.id],holder.ends_on,link.created_at,link.created_by,holder.automatic
			FROM member JOIN role_holders holder ON holder.user_id=member.id
			JOIN roles role ON role.id=holder.role_id AND role.status='active'
			LEFT JOIN user_role_assignments link ON NOT holder.automatic AND link.user_id=holder.user_id AND link.role_id=holder.role_id AND link.ended_at IS NULL
			JOIN role_group_grants edge ON edge.source_role_id=role.id AND edge.ended_at IS NULL
			JOIN groups grp ON grp.id=edge.granted_group_id AND grp.status='active'
		), ways AS (
			SELECT * FROM seeds
			UNION ALL
			SELECT target.id,ways.names||target.name,ways.types||'group'::text,ways.visited||target.id,ways.ends_on,ways.given_at,ways.given_by,ways.everyone
			FROM ways JOIN group_grants edge ON edge.source_group_id=ways.group_id AND edge.ended_at IS NULL
			JOIN groups target ON target.id=edge.granted_group_id AND target.status='active'
			WHERE NOT target.id=ANY(ways.visited)
		)
		SELECT ways.group_id::text,grp.name,member.username,ways.names,ways.types,ways.ends_on,ways.given_at,COALESCE(giver.username,''),ways.everyone
		FROM ways CROSS JOIN member JOIN groups grp ON grp.id=ways.group_id LEFT JOIN users giver ON giver.id=ways.given_by
		WHERE ($2='' OR ways.group_id::text=$2)
		ORDER BY grp.name,ways.ends_on DESC NULLS FIRST,cardinality(ways.names),array_to_string(ways.names,' ')`, userID, groupID)
	if err != nil {
		return nil, databaseError(err, "user")
	}
	defer rows.Close()
	var out []GroupAccess
	for rows.Next() {
		var id, name, username string
		var way AccessWay
		if err := rows.Scan(&id, &name, &username, &way.Path, &way.PathTypes, &way.EndsOn, &way.GivenAt, &way.GivenBy, &way.Everyone); err != nil {
			return nil, err
		}
		way.Path = append([]string{username}, way.Path...)
		way.PathTypes = append([]string{"user"}, way.PathTypes...)
		if len(out) == 0 || out[len(out)-1].ID != id {
			out = append(out, GroupAccess{ID: id, Name: name})
		}
		out[len(out)-1].Ways = append(out[len(out)-1].Ways, way)
	}
	return out, rows.Err()
}

// groupReach is every active group and the active groups it includes, all the
// way down, itself among them.
const groupReach = `reach(source_id,group_id) AS (
		SELECT id,id FROM groups WHERE status='active'
		UNION
		SELECT reach.source_id,edge.granted_group_id FROM reach
		JOIN group_grants edge ON edge.source_group_id=reach.group_id AND edge.ended_at IS NULL
		JOIN groups target ON target.id=edge.granted_group_id AND target.status='active'
	)`

// keptLonger holds when the account link.user_id keeps group link.group_id
// after link.ends_on another way: through another membership or a role that
// lasts longer. It needs groupReach.
const keptLonger = `(EXISTS (SELECT 1 FROM user_group_memberships other JOIN reach ON reach.source_id=other.group_id AND reach.group_id=link.group_id
			WHERE other.user_id=link.user_id AND other.ended_at IS NULL AND other.id<>link.id AND (other.ends_on IS NULL OR other.ends_on>link.ends_on))
		OR EXISTS (SELECT 1 FROM role_holders holder JOIN roles role ON role.id=holder.role_id AND role.status='active'
			JOIN role_group_grants edge ON edge.source_role_id=role.id AND edge.ended_at IS NULL
			JOIN reach ON reach.source_id=edge.granted_group_id AND reach.group_id=link.group_id
			WHERE holder.user_id=link.user_id AND (holder.ends_on IS NULL OR holder.ends_on>link.ends_on)))`

// Ending is a group or role that some active accounts lose soon: how many,
// and the first day one does.
type Ending struct {
	Kind, ID, Name, DisplayName string
	Accounts                    int
	First                       time.Time
}

// EndingSoon lists the groups and roles the acting user may manage the
// members of where active accounts lose access by the day until, soonest
// first. A membership kept longer another way doesn't count.
func (s *Service) EndingSoon(ctx context.Context, until time.Time) ([]Ending, error) {
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE `+groupReach+`, ending(kind,target_id,ends_on) AS (
			SELECT 'group',link.group_id,link.ends_on FROM user_group_memberships link
			JOIN users member ON member.id=link.user_id AND member.status='active'
			JOIN groups grp ON grp.id=link.group_id AND grp.status='active'
			WHERE link.ended_at IS NULL AND link.ends_on<=$1 AND NOT `+keptLonger+`
			UNION ALL
			SELECT 'role',link.role_id,link.ends_on FROM user_role_assignments link
			JOIN users member ON member.id=link.user_id AND member.status='active'
			JOIN roles role ON role.id=link.role_id AND role.status='active'
			WHERE link.ended_at IS NULL AND link.ends_on<=$1
		)
		SELECT ending.kind,ending.target_id::text,COALESCE(grp.name,role.name),COALESCE(grp.display_name,role.display_name),count(*),min(ending.ends_on)
		FROM ending LEFT JOIN groups grp ON ending.kind='group' AND grp.id=ending.target_id
		LEFT JOIN roles role ON ending.kind='role' AND role.id=ending.target_id
		GROUP BY 1,2,3,4 ORDER BY min(ending.ends_on),3`, date(until))
	if err != nil {
		return nil, databaseError(err, "access")
	}
	var all []Ending
	for rows.Next() {
		var e Ending
		if err := rows.Scan(&e.Kind, &e.ID, &e.Name, &e.DisplayName, &e.Accounts, &e.First); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err == nil {
		return all, nil
	}
	var out []Ending
	for _, e := range all {
		if err := authorizeObject(ctx, s.pool, ActionManageMembers, e.Kind, e.ID); err == nil {
			out = append(out, e)
		} else if !IsKind(err, KindForbidden) {
			return nil, err
		}
	}
	return out, nil
}

// limitPhrase says a time limit for a summary: "3 months", or "no limit".
func limitPhrase(limit string) string {
	if limit == "" {
		return "no limit"
	}
	return LimitLabel(limit)
}

// endSummary describes a changed end for history.
func endSummary(event HistoryEvent, target, account string) string {
	to := event.Details["ends_on"]
	switch {
	case event.Details["because"] == "time_limit":
		return "Moved the end of " + target + " for " + account + " to " + to + ", for its time limit."
	case event.Details["access_request_id"] != "":
		return "Moved the end of " + target + " for " + account + " to " + to + ", by an approved request."
	case to == "":
		return "Removed the end of " + target + " for " + account + "."
	default:
		return "Changed the end of " + target + " for " + account + " to " + to + selfGivenText(event) + "."
	}
}

// durationPhrase is "for 3 months" or "with no end", for a summary.
func durationPhrase(d string) string {
	if d == "none" {
		return "with no end"
	}
	return "for " + LimitLabel(d)
}

// untilOrNoEnd is " until 2027-01-04" or ", with no end".
func untilOrNoEnd(event HistoryEvent) string {
	if text := untilText(event); text != "" {
		return text
	}
	return ", with no end"
}

// untilText is " until 2027-01-04" for a summary, or nothing.
func untilText(event HistoryEvent) string {
	if day := strings.TrimSpace(event.Details["ends_on"]); day != "" {
		return " until " + day
	}
	return ""
}
