package application

import (
	"context"
	"errors"
	"grant/internal/clock"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// AccessNotices emails people that their access ends, about requests, that
// an administrator changed their address, and that single sign-on was linked.
// Selfservice provides it, since its mail worker sends account email.
type AccessNotices interface {
	// QueueAccessEndingNotice queues the reminder to the person's confirmed
	// address in tx and returns its workflow, or "" when there is nobody to
	// email.
	QueueAccessEndingNotice(ctx context.Context, tx pgx.Tx, userID string) (string, error)
	// QueueRequestNotice queues a request email of kind waiting (to an
	// approver) or decided (to the requester) in the same way.
	QueueRequestNotice(ctx context.Context, tx pgx.Tx, userID, kind string) (string, error)
	// QueueEmailChangedNotice tells previous, the person's confirmed address
	// until madeBy changed it in tx, about the change, and reports whether
	// it queued that.
	QueueEmailChangedNotice(ctx context.Context, tx pgx.Tx, userID, previous, madeBy string) (bool, error)
	// QueueOIDCLinkedNotice tells the person's confirmed address that single
	// sign-on was just linked to their account.
	QueueOIDCLinkedNotice(ctx context.Context, tx pgx.Tx, userID string) (string, error)
}

func (s *Service) ConfigureAccessNotices(notices AccessNotices) { s.accessNotices = notices }

// Reminder stages: 14 days before the last day, then 1. A stage counts only
// when the last day was chosen before it began, so access given for a week
// gets the second reminder only, and the first one is skipped once the second
// is due.
var reminderStages = []int{14, 1}

// dueReminder is a reminder to queue: whose access, which, and its stage.
type dueReminder struct {
	id, userID, targetID string
	endsOn               time.Time
	days                 int
}

// QueueAccessReminders queues the reminder emails that are due: to people,
// for groups and roles given to them directly that end, unless they keep the
// group longer another way. Each stage is recorded once per last day, emailed
// or not, so choosing another last day starts the reminders again.
func (s *Service) QueueAccessReminders(ctx context.Context) (int, error) {
	if s.accessNotices == nil {
		return 0, nil
	}
	total := 0
	for _, spec := range []relationSpec{membershipSpec("", "", "", ""), assignmentSpec("", "", "", "")} {
		due, err := s.dueReminders(ctx, spec)
		if err != nil {
			return total, err
		}
		for _, r := range due {
			queued, err := s.queueReminder(ctx, spec, r)
			if err != nil {
				return total, err
			}
			if queued {
				total++
			}
		}
	}
	return total, nil
}

func (s *Service) dueReminders(ctx context.Context, spec relationSpec) ([]dueReminder, error) {
	column, kept := "membership_id", "NOT "+keptLonger
	if spec.rightKind == "role" {
		column, kept = "assignment_id", "true"
	}
	today := Today()
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE `+groupReach+`
		SELECT link.id::text,link.user_id::text,link.`+spec.rightColumn+`::text,link.ends_on,stage.days
		FROM `+spec.table+` link
		JOIN users person ON person.id=link.user_id AND person.kind='person' AND person.status='active' AND NOT person.is_break_glass
		JOIN `+spec.rightTable+` target ON target.id=link.`+spec.rightColumn+` AND target.status='active'
		CROSS JOIN unnest($2::int[]) stage(days)
		WHERE link.ended_at IS NULL AND link.ends_on>=$1 AND link.ends_on-stage.days<=$1
			AND (stage.days=1 OR link.ends_on-$1>1)
			AND (link.end_set_at AT TIME ZONE $3)::date<link.ends_on-stage.days
			AND NOT EXISTS (SELECT 1 FROM access_reminders sent WHERE sent.`+column+`=link.id AND sent.ends_on=link.ends_on AND sent.days_before=stage.days)
			AND `+kept+`
		ORDER BY link.ends_on,link.id LIMIT 200`, today, reminderStages, clock.Zone().String())
	if err != nil {
		return nil, databaseError(err, "reminders")
	}
	defer rows.Close()
	var out []dueReminder
	for rows.Next() {
		var r dueReminder
		if err := rows.Scan(&r.id, &r.userID, &r.targetID, &r.endsOn, &r.days); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// queueReminder records one reminder and queues its email, if the access is
// still as it was found.
func (s *Service) queueReminder(ctx context.Context, spec relationSpec, r dueReminder) (bool, error) {
	queued := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var still bool
		if err := tx.QueryRow(ctx, `SELECT ended_at IS NULL AND ends_on=$2 FROM `+spec.table+` WHERE id=$1 FOR UPDATE`, r.id, r.endsOn).Scan(&still); err != nil || !still {
			return err
		}
		endsWith, err := endsWithIt(ctx, tx, spec, r)
		if err != nil {
			return err
		}
		keep := false
		if spec.rightKind == "role" {
			if keep, err = s.keepInMyAccount(ctx, tx, r.userID, r.targetID); err != nil {
				return err
			}
		}
		column := "membership_id"
		if spec.rightKind == "role" {
			column = "assignment_id"
		}
		var id string
		err = tx.QueryRow(ctx, `INSERT INTO access_reminders(user_id,`+column+`,ends_on,days_before,ends_with,keep_in_my_account)
			VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING id::text`, r.userID, r.id, r.endsOn, r.days, endsWith, keep).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // another replica got there first
		}
		if err != nil {
			return err
		}
		workflow, err := s.accessNotices.QueueAccessEndingNotice(ctx, tx, r.userID)
		if err != nil || workflow == "" {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE access_reminders SET workflow_id=$2 WHERE id=$1`, id, workflow); err != nil {
			return err
		}
		queued = true
		return s.recordGeneric(ctx, tx, "access_reminder.queued", map[string]string{"user_id": r.userID, spec.rightColumn: r.targetID,
			"relationship_id": r.id, "ends_on": dayText(&r.endsOn), "days_before": strconv.Itoa(r.days), "workflow_id": workflow})
	})
	return queued, err
}

// keepInMyAccount reports whether the person can ask in My account to keep a
// role longer: an active service offers it and lets them ask (mayAsk).
func (s *Service) keepInMyAccount(ctx context.Context, tx pgx.Tx, userID, roleID string) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT ARRAY(SELECT audience.group_id::text FROM service_audience audience WHERE audience.service_id=service.id)
		FROM roles role JOIN service_roles offered ON offered.role_id=role.id
		JOIN services service ON service.id=offered.service_id AND service.status='active'
		JOIN domains service_domain ON service_domain.id=service.domain_id AND service_domain.status='active'
		JOIN domains role_domain ON role_domain.id=role.domain_id
		WHERE role.id=$1 AND role.status='active' AND role.requestable AND NOT role.builtin AND `+inServiceDomain, roleID)
	if err != nil {
		return false, err
	}
	audiences, err := pgx.CollectRows(rows, pgx.RowTo[[]string])
	if err != nil || len(audiences) == 0 {
		return false, err
	}
	effective, err := effectiveGroupsIn(ctx, tx, userID)
	if err != nil {
		return false, err
	}
	for _, audience := range audiences {
		if mayAsk(effective, audience) {
			return true, nil
		}
	}
	return false, nil
}

// endsWithIt names the groups the person loses with this access: those it
// includes or gives that they don't keep another way after its last day.
func endsWithIt(ctx context.Context, tx pgx.Tx, spec relationSpec, r dueReminder) ([]string, error) {
	from := `SELECT reach.group_id FROM reach WHERE reach.source_id=$2 AND reach.group_id<>$2`
	if spec.rightKind == "role" {
		from = `SELECT reach.group_id FROM role_group_grants edge JOIN reach ON reach.source_id=edge.granted_group_id
			WHERE edge.source_role_id=$2 AND edge.ended_at IS NULL`
	}
	rows, err := tx.Query(ctx, `WITH RECURSIVE `+groupReach+`, lost(group_id) AS (`+from+`)
		SELECT DISTINCT grp.name FROM lost JOIN groups grp ON grp.id=lost.group_id
		WHERE NOT EXISTS (SELECT 1 FROM user_group_memberships other JOIN reach ON reach.source_id=other.group_id AND reach.group_id=lost.group_id
				WHERE other.user_id=$1 AND other.ended_at IS NULL AND other.id<>$3 AND (other.ends_on IS NULL OR other.ends_on>$4))
			AND NOT EXISTS (SELECT 1 FROM role_holders holder JOIN roles role ON role.id=holder.role_id AND role.status='active'
				JOIN role_group_grants edge ON edge.source_role_id=role.id AND edge.ended_at IS NULL
				JOIN reach ON reach.source_id=edge.granted_group_id AND reach.group_id=lost.group_id
				WHERE holder.user_id=$1 AND holder.role_id<>$2 AND (holder.ends_on IS NULL OR holder.ends_on>$4))
		ORDER BY 1`, r.userID, r.targetID, r.id, r.endsOn)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}
