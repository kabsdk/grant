package application

import (
	"context"
	"time"
)

// PersonHolding is a role or group a person holds directly, as My account's
// overview lists it. Kind is role or group; EndsOn is its last day, if it
// has one.
type PersonHolding struct {
	Kind, ID, Name, DisplayName string
	EndsOn                      *time.Time
}

// PersonAccess lists the active roles and groups a person holds directly,
// leaving out those Grant makes itself, the soonest to end first.
func (s *Service) PersonAccess(ctx context.Context, userID string) ([]PersonHolding, error) {
	rows, err := s.pool.Query(ctx, `SELECT 'role',role.id::text,role.name,role.display_name,assignment.ends_on
		FROM user_role_assignments assignment JOIN roles role ON role.id=assignment.role_id AND role.status='active' AND NOT role.builtin
		WHERE assignment.user_id=$1 AND assignment.ended_at IS NULL
		UNION ALL
		SELECT 'group',grp.id::text,grp.name,grp.display_name,membership.ends_on
		FROM user_group_memberships membership JOIN groups grp ON grp.id=membership.group_id AND grp.status='active' AND NOT grp.builtin
		WHERE membership.user_id=$1 AND membership.ended_at IS NULL
		ORDER BY 5 NULLS LAST,4,3`, userID)
	if err != nil {
		return nil, databaseError(err, "user")
	}
	defer rows.Close()
	var out []PersonHolding
	for rows.Next() {
		var v PersonHolding
		if err := rows.Scan(&v.Kind, &v.ID, &v.Name, &v.DisplayName, &v.EndsOn); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// holdingSources says, for each group a person has, the role or group they
// hold directly that gives it: the first step of its shortest path.
func (s *Service) holdingSources(ctx context.Context, userID string) (map[string]bool, map[string]PersonHolding, error) {
	_, paths, err := userAccess(ctx, s.pool, userID, "", "", 2147483647)
	if err != nil {
		return nil, nil, err
	}
	held, err := s.PersonAccess(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	byName := make(map[string]PersonHolding, len(held))
	for _, h := range held {
		byName[h.Kind+" "+h.Name] = h
	}
	effective := make(map[string]bool, len(paths))
	sources := make(map[string]PersonHolding, len(paths))
	for _, path := range paths {
		effective[path.ID] = true
		if len(path.Path) > 1 && len(path.PathTypes) > 1 {
			if h, ok := byName[path.PathTypes[1]+" "+path.Path[1]]; ok {
				sources[path.ID] = h
			}
		}
	}
	return effective, sources, nil
}
