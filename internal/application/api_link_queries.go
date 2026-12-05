package application

import "context"

func (s *Service) ListGroupMemberships(ctx context.Context, groupName string, page Page) (PageResult[DirectRelation], error) {
	group, err := s.FindGroupByName(ctx, groupName)
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	return s.listUserLinks(ctx, "user_group_memberships", "group_id", group.ID, page)
}

func (s *Service) ListRoleAssignments(ctx context.Context, roleName string, page Page) (PageResult[DirectRelation], error) {
	role, err := s.FindRoleByName(ctx, roleName)
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	return s.listUserLinks(ctx, "user_role_assignments", "role_id", role.ID, page)
}

func (s *Service) listUserLinks(ctx context.Context, table, parentColumn, parentID string, page Page) (PageResult[DirectRelation], error) {
	rows, err := s.pool.Query(ctx, `SELECT rel.id::text,u.id::text,u.username,rel.ends_on
		FROM `+table+` rel JOIN users u ON u.id=rel.user_id
		WHERE rel.`+parentColumn+`=$1 AND rel.ended_at IS NULL AND u.username>$2
		ORDER BY u.username LIMIT $3`, parentID, page.After, page.Limit+1)
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	defer rows.Close()
	result := PageResult[DirectRelation]{Values: make([]DirectRelation, 0, page.Limit)}
	for rows.Next() {
		var value DirectRelation
		if err := rows.Scan(&value.ID, &value.OtherID, &value.OtherName, &value.EndsOn); err != nil {
			return result, err
		}
		result.Values = append(result.Values, value)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return trimPage(result, page.Limit), nil
}

func (s *Service) ListGroupGrants(ctx context.Context, groupName string, page Page) (PageResult[DirectRelation], error) {
	group, err := s.FindGroupByName(ctx, groupName)
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT rel.id::text,g.id::text,g.name
		FROM group_grants rel JOIN groups g ON g.id=rel.granted_group_id
		WHERE rel.source_group_id=$1 AND rel.ended_at IS NULL AND g.name>$2
		ORDER BY g.name LIMIT $3`, group.ID, page.After, page.Limit+1)
	return scanDirectPage(rows, err, page.Limit)
}

func (s *Service) ListGrantedGroups(ctx context.Context, roleName string, page Page) (PageResult[DirectRelation], error) {
	role, err := s.FindRoleByName(ctx, roleName)
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	rows, err := s.pool.Query(ctx, `SELECT rel.id::text,g.id::text,g.name
		FROM role_group_grants rel JOIN groups g ON g.id=rel.granted_group_id
		WHERE rel.source_role_id=$1 AND rel.ended_at IS NULL AND g.name>$2
		ORDER BY g.name LIMIT $3`, role.ID, page.After, page.Limit+1)
	return scanDirectPage(rows, err, page.Limit)
}

type directRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func scanDirectPage(rows directRows, err error, limit int) (PageResult[DirectRelation], error) {
	if err != nil {
		return PageResult[DirectRelation]{}, err
	}
	defer rows.Close()
	result := PageResult[DirectRelation]{Values: make([]DirectRelation, 0, limit)}
	for rows.Next() {
		var value DirectRelation
		if err := rows.Scan(&value.ID, &value.OtherID, &value.OtherName); err != nil {
			return result, err
		}
		result.Values = append(result.Values, value)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return trimPage(result, limit), nil
}

func trimPage[T any](result PageResult[T], limit int) PageResult[T] {
	if len(result.Values) > limit {
		result.Values = result.Values[:limit]
		result.HasMore = true
	}
	return result
}
