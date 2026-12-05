package application

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Holder is an account that has a group or role now, and one way it has it:
// Path runs from the account's username to the group or role, with the type
// of each step in PathTypes, so a direct member's path has two steps. EndsOn
// is when that way ends, nil for never.
type Holder struct {
	ID, Username, DisplayName, Kind string
	Path, PathTypes                 []string
	EndsOn                          *time.Time
}

// Direct reports whether the holder's way is a direct membership or role
// assignment.
func (h Holder) Direct() bool { return len(h.Path) == 2 }

// HolderPage is a page of holders with how many there are in all and how
// many have it directly.
type HolderPage struct {
	Rows          []Holder
	Total, Direct int
}

// HolderFilter narrows holders to those matching Query, and to direct members
// when Direct is set. Each holder comes with the way that decides when they
// lose it: the latest end, then the shortest way; with Direct, their direct
// membership.
type HolderFilter struct {
	Query         string
	Direct        bool
	Offset, Limit int
}

// GroupHolders lists the active accounts that have an active group, each with
// its shortest way to it: directly, through groups that include it, or through
// a role that gives one of those.
func (s *Service) GroupHolders(ctx context.Context, groupID string, f HolderFilter) (HolderPage, error) {
	return s.holders(ctx, `WITH RECURSIVE up(group_id,path,types,depth,visited) AS (
			SELECT grp.id,ARRAY[grp.name],ARRAY['group'],0,ARRAY[grp.id] FROM groups grp WHERE grp.id=$1 AND grp.status='active'
			UNION ALL
			SELECT source.id,source.name||up.path,'group'::text||up.types,up.depth+1,up.visited||source.id FROM up
			JOIN group_grants edge ON edge.granted_group_id=up.group_id AND edge.ended_at IS NULL
			JOIN groups source ON source.id=edge.source_group_id AND source.status='active' AND NOT source.id=ANY(up.visited)
		), ways(user_id,path,types,depth,ends_on) AS (
			SELECT membership.user_id,up.path,up.types,up.depth,membership.ends_on FROM up
			JOIN user_group_memberships membership ON membership.group_id=up.group_id AND membership.ended_at IS NULL
			UNION ALL
			SELECT holder.user_id,role.name||up.path,'role'::text||up.types,up.depth+1,holder.ends_on FROM up
			JOIN role_group_grants edge ON edge.granted_group_id=up.group_id AND edge.ended_at IS NULL
			JOIN roles role ON role.id=edge.source_role_id AND role.status='active'
			JOIN role_holders holder ON holder.role_id=role.id
		)`, groupID, f)
}

// RoleHolders lists the active accounts that have a role, all directly.
func (s *Service) RoleHolders(ctx context.Context, roleID string, f HolderFilter) (HolderPage, error) {
	return s.holders(ctx, `WITH ways(user_id,path,types,depth,ends_on) AS (
			SELECT holder.user_id,ARRAY[role.name],ARRAY['role'],0,holder.ends_on FROM role_holders holder
			JOIN roles role ON role.id=holder.role_id AND role.status='active' WHERE holder.role_id=$1
		)`, roleID, f)
}

// holders pages through the holders that the query in with finds as ways.
func (s *Service) holders(ctx context.Context, with, id string, f HolderFilter) (HolderPage, error) {
	var out HolderPage
	with += `, best AS (
			SELECT DISTINCT ON (ways.user_id) ways.* FROM ways
			ORDER BY ways.user_id,ways.ends_on DESC NULLS FIRST,ways.depth,array_to_string(ways.path,' ')
		), direct AS (SELECT * FROM ways WHERE depth=0)`
	member := func(from string) string {
		return from + ` JOIN users member ON member.id=chosen.user_id AND member.status='active'
		WHERE ($2='%%' OR lower(member.username) LIKE $2 OR lower(member.display_name) LIKE $2)`
	}
	pattern := likePattern(f.Query)
	if err := s.pool.QueryRow(ctx, with+` SELECT (SELECT count(*) FROM `+member("best chosen")+`),(SELECT count(*) FROM `+member("direct chosen")+`)`,
		id, pattern).Scan(&out.Total, &out.Direct); err != nil {
		return out, err
	}
	rows, err := s.pool.Query(ctx, with+` SELECT member.id::text,member.username,member.display_name,member.kind,chosen.path,chosen.types,chosen.ends_on
		FROM `+member(`(SELECT * FROM best WHERE NOT $3 UNION ALL SELECT * FROM direct WHERE $3) chosen`)+`
		ORDER BY lower(member.display_name),member.username OFFSET $4 LIMIT $5`, id, pattern, f.Direct, f.Offset, f.Limit)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var h Holder
		if err := rows.Scan(&h.ID, &h.Username, &h.DisplayName, &h.Kind, &h.Path, &h.PathTypes, &h.EndsOn); err != nil {
			return out, err
		}
		h.Path = append([]string{h.Username}, h.Path...)
		h.PathTypes = append([]string{"user"}, h.PathTypes...)
		out.Rows = append(out.Rows, h)
	}
	return out, rows.Err()
}

// Manager is someone who manages what is in a domain: an owner of the domain
// or of one above it.
type Manager struct {
	Username, DisplayName string
	// Domain is the path of the domain they own, DomainID its ID and
	// DomainName its display name.
	Domain, DomainID, DomainName string
}

// DomainManagers lists the owners of a domain and of every domain above it,
// the nearest first.
func (s *Service) DomainManagers(ctx context.Context, path string) ([]Manager, error) {
	paths := []string{path}
	for p := path; p != ""; {
		if i := strings.LastIndex(p, "/"); i >= 0 {
			p = p[:i]
		} else {
			p = ""
		}
		paths = append(paths, p)
	}
	rows, err := s.pool.Query(ctx, `SELECT usr.username,usr.display_name,domain.path,domain.id::text,domain.display_name FROM domain_owners owner
		JOIN domains domain ON domain.id=owner.domain_id JOIN users usr ON usr.id=owner.user_id AND usr.status='active'
		WHERE owner.ended_at IS NULL AND domain.path=ANY($1)
		ORDER BY array_position($1,domain.path),lower(usr.display_name)`, paths)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Manager, error) {
		var m Manager
		return m, row.Scan(&m.Username, &m.DisplayName, &m.Domain, &m.DomainID, &m.DomainName)
	})
}

// ServicesOffering lists the services that offer a role in My account.
func (s *Service) ServicesOffering(ctx context.Context, roleID string) ([]ServiceRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT svc.id::text,svc.name,svc.display_name,svc.url,COALESCE(d.path,''),svc.status,0
		FROM service_roles offered JOIN services svc ON svc.id=offered.service_id LEFT JOIN domains d ON d.id=svc.domain_id
		WHERE offered.role_id=$1 ORDER BY lower(svc.display_name)`, roleID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (ServiceRow, error) {
		var r ServiceRow
		return r, row.Scan(&r.ID, &r.Name, &r.DisplayName, &r.URL, &r.Domain, &r.Status, &r.Roles)
	})
}

// RoleDelegations lists the active delegations a role carries.
func (s *Service) RoleDelegations(ctx context.Context, roleID string) ([]Delegation, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+delegationColumns+` FROM delegations delegation
		JOIN domains domain ON domain.id=delegation.domain_id JOIN roles role ON role.id=delegation.role_id
		WHERE delegation.ended_at IS NULL AND delegation.role_id=$1 ORDER BY domain.path,delegation.id`, roleID)
	if err != nil {
		return nil, err
	}
	values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Delegation, error) { return scanDelegation(row) })
	if err != nil {
		return nil, err
	}
	for i := range values {
		if values[i].Targets, err = delegationTargets(ctx, s.pool, values[i].ID); err != nil {
			return nil, err
		}
	}
	return values, nil
}
