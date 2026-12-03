package accountstate

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Self-service password reset (Forgot password, and the set-password links
// Grant emails) lets whoever controls a person's mailbox choose their LDAP
// password. A group can turn it off for its members. Whether it is off for a
// person, and why, comes from one place: the SQL function
// grant_password_reset_blockers (migration 000052), which follows LDAP's
// membership rules. Forgot password, the emailed links, My account and
// management all read it through ResetBlockers.

// Ways a person gets a blocking group.
const (
	ViaDirect = "direct"
	ViaGroup  = "group"
	ViaRole   = "role"
)

// ResetBlocker is a group that turns self-service password reset off for a
// person, and one way they get it: directly, or through the group or role
// named by Via.
type ResetBlocker struct {
	GroupID, GroupName, GroupDisplayName string
	Via, ViaID, ViaName, ViaDisplayName  string
}

// Queryer is a pool, connection or transaction.
type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// ResetBlockers lists the groups that turn self-service password reset off
// for userID, each with every way the person gets it. None means it is
// allowed. Only active people are ever blocked; anyone else gets none.
func ResetBlockers(ctx context.Context, db Queryer, userID string) ([]ResetBlocker, error) {
	rows, err := db.Query(ctx, `SELECT group_id::text,group_name,group_display_name,via_type,via_id::text,via_name,via_display_name
		FROM grant_password_reset_blockers($1::uuid)`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ResetBlocker, error) {
		var b ResetBlocker
		return b, row.Scan(&b.GroupID, &b.GroupName, &b.GroupDisplayName, &b.Via, &b.ViaID, &b.ViaName, &b.ViaDisplayName)
	})
}

// DescribeResetBlockers explains blockers in plain words, one line per
// group, such as "System administrators (g_sys_admin) — through
// Infrastructure administrators (g_infra_admin)". People see these lines in
// My account and in the email Forgot password sends instead of a link, and
// administrators see them in management, so everyone reads the same reason.
func DescribeResetBlockers(blockers []ResetBlocker) []string {
	var lines []string
	var ways []string
	flush := func(b ResetBlocker) {
		lines = append(lines, named(b.GroupDisplayName, b.GroupName)+" — "+joinWays(ways))
		ways = ways[:0]
	}
	for i, b := range blockers {
		switch b.Via {
		case ViaDirect:
			ways = append(ways, "directly")
		case ViaRole:
			ways = append(ways, "through the role "+named(b.ViaDisplayName, b.ViaName))
		default:
			ways = append(ways, "through "+named(b.ViaDisplayName, b.ViaName))
		}
		if i == len(blockers)-1 || blockers[i+1].GroupID != b.GroupID {
			flush(b)
		}
	}
	return lines
}

// BlockerGroupNames lists the blocking groups' names once each, for audit
// records.
func BlockerGroupNames(blockers []ResetBlocker) string {
	var names []string
	for i, b := range blockers {
		if i == 0 || blockers[i-1].GroupID != b.GroupID {
			names = append(names, b.GroupName)
		}
	}
	return strings.Join(names, ",")
}

func named(display, name string) string {
	if display == "" || display == name {
		return name
	}
	return display + " (" + name + ")"
}

func joinWays(ways []string) string {
	switch len(ways) {
	case 0:
		return ""
	case 1:
		return ways[0]
	}
	return strings.Join(ways[:len(ways)-1], ", ") + " and " + ways[len(ways)-1]
}
