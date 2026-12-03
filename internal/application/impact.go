package application

import (
	"context"
	"sort"
)

// effectiveAccess lists every (user, group) pair and every (user, role) pair
// an active user has: memberships, roles (r_iam_user included), the groups
// roles give, and the groups those groups give. Groups, roles, and users in
// the arrays $1, $2, and $3 count as gone, which previews switching them off.
const effectiveAccess = `effective_roles(user_id,role_id) AS (
		SELECT holder.user_id,holder.role_id FROM role_holders holder
		JOIN users member ON member.id=holder.user_id AND member.status='active' AND member.id<>ALL($3::uuid[])
		JOIN roles role ON role.id=holder.role_id AND role.status='active' AND role.id<>ALL($2::uuid[])
	), group_seeds(user_id,group_id) AS (
		SELECT membership.user_id,membership.group_id FROM user_group_memberships membership
		JOIN users member ON member.id=membership.user_id AND member.status='active' AND member.id<>ALL($3::uuid[])
		JOIN groups target ON target.id=membership.group_id AND target.status='active' AND target.id<>ALL($1::uuid[])
		WHERE membership.ended_at IS NULL
		UNION
		SELECT effective.user_id,edge.granted_group_id FROM effective_roles effective
		JOIN role_group_grants edge ON edge.source_role_id=effective.role_id AND edge.ended_at IS NULL
		JOIN groups target ON target.id=edge.granted_group_id AND target.status='active' AND target.id<>ALL($1::uuid[])
	), effective_groups(user_id,group_id) AS (
		SELECT user_id,group_id FROM group_seeds
		UNION
		SELECT effective.user_id,edge.granted_group_id FROM effective_groups effective
		JOIN group_grants edge ON edge.source_group_id=effective.group_id AND edge.ended_at IS NULL
		JOIN groups target ON target.id=edge.granted_group_id AND target.status='active' AND target.id<>ALL($1::uuid[])
	)`

// Loss is access one user would lose.
type Loss struct {
	Username string `json:"username"`
	Type     string `json:"type"`
	Name     string `json:"name"`
}

// Impact is what disabling or retiring something takes away. Retiring also
// removes its links, which disabling keeps for later.
type Impact struct {
	Losses []Loss `json:"losses"`
	// Users is how many different users lose something.
	Users int `json:"users"`
}

type exclusion struct{ groups, roles, users []string }

// PreviewImpact shows who loses what if a user, group, role, or domain (with
// everything inside it) were switched off now. Anyone who may act on the
// object may see it.
func (s *Service) PreviewImpact(ctx context.Context, kind, name string) (Impact, error) {
	var out exclusion
	var scope Scope
	switch kind {
	case "user", "group", "role":
		table, column := kind+"s", "name"
		if kind == "user" {
			column = "username"
		}
		var id string
		if err := s.pool.QueryRow(ctx, `SELECT id::text FROM `+table+` WHERE `+column+`=$1`, name).Scan(&id); err != nil {
			return Impact{}, scanNotFound(err, kind+" "+name)
		}
		var err error
		if scope, err = scopeOf(ctx, s.pool, kind, id); err != nil {
			return Impact{}, err
		}
		switch kind {
		case "user":
			out.users = []string{id}
		case "group":
			out.groups = []string{id}
		default:
			out.roles = []string{id}
		}
	case "domain":
		domain, err := s.FindDomainByPath(ctx, name)
		if err != nil {
			return Impact{}, err
		}
		scope = Scope{DomainID: domain.ID}
		err = s.pool.QueryRow(ctx, `WITH RECURSIVE subtree(id) AS (
			SELECT $1::uuid UNION ALL SELECT child.id FROM domains child JOIN subtree ON child.parent_id=subtree.id
		) SELECT ARRAY(SELECT id::text FROM groups WHERE domain_id IN (SELECT id FROM subtree)),
			ARRAY(SELECT id::text FROM roles WHERE domain_id IN (SELECT id FROM subtree)),
			ARRAY(SELECT id::text FROM users WHERE domain_id IN (SELECT id FROM subtree))`, domain.ID).
			Scan(&out.groups, &out.roles, &out.users)
		if err != nil {
			return Impact{}, err
		}
	default:
		return Impact{}, &AppError{Kind: KindValidation, Field: "type", Message: "type must be user, group, role, or domain"}
	}
	if err := authorizeAny(ctx, s.pool, scope); err != nil {
		return Impact{}, err
	}
	return s.impact(ctx, s.pool, out)
}

func (s *Service) impact(ctx context.Context, db queryer, gone exclusion) (Impact, error) {
	before, err := effectivePairs(ctx, db, exclusion{})
	if err != nil {
		return Impact{}, err
	}
	after, err := effectivePairs(ctx, db, gone)
	if err != nil {
		return Impact{}, err
	}
	result := Impact{Losses: []Loss{}}
	users := map[string]bool{}
	for pair := range before {
		if !after[pair] {
			result.Losses = append(result.Losses, pair)
			users[pair.Username] = true
		}
	}
	sort.Slice(result.Losses, func(i, j int) bool {
		a, b := result.Losses[i], result.Losses[j]
		if a.Username != b.Username {
			return a.Username < b.Username
		}
		if a.Type != b.Type {
			return a.Type > b.Type // roles first
		}
		return a.Name < b.Name
	})
	result.Users = len(users)
	return result, nil
}

func effectivePairs(ctx context.Context, db queryer, gone exclusion) (map[Loss]bool, error) {
	none := func(values []string) []string {
		if values == nil {
			return []string{}
		}
		return values
	}
	rows, err := db.Query(ctx, `WITH RECURSIVE `+effectiveAccess+`
		SELECT member.username,'group',target.name FROM effective_groups effective
		JOIN users member ON member.id=effective.user_id AND NOT member.is_break_glass
		JOIN groups target ON target.id=effective.group_id
		UNION
		SELECT member.username,'role',role.name FROM effective_roles effective
		JOIN users member ON member.id=effective.user_id
		JOIN roles role ON role.id=effective.role_id`, none(gone.groups), none(gone.roles), none(gone.users))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pairs := map[Loss]bool{}
	for rows.Next() {
		var pair Loss
		if err := rows.Scan(&pair.Username, &pair.Type, &pair.Name); err != nil {
			return nil, err
		}
		pairs[pair] = true
	}
	return pairs, rows.Err()
}
