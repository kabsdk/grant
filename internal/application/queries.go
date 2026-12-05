package application

import (
	"context"
	"strings"

	"grant/internal/accountstate"
	"grant/internal/groups"
	"grant/internal/identity"
	grantpostgres "grant/internal/postgres"
	"grant/internal/roles"
	"time"
)

type DirectRelation struct {
	ID        string
	OtherID   string
	OtherName string
	// EndsOn is the last day of a membership or role assignment, nil for
	// none; grants between groups and roles have none.
	EndsOn *time.Time
}

type GrantRelation struct {
	ID          string
	SourceID    string
	SourceName  string
	GrantedID   string
	GrantedName string
}

type AccessPath struct {
	ID        string
	Name      string
	Direct    bool
	Path      []string
	PathTypes []string
}

type Page struct {
	After string
	Limit int
}

type PageResult[T any] struct {
	Values  []T
	HasMore bool
}

func (a AccessPath) Explanation() string { return strings.Join(a.Path, " → ") }

type UserDetail struct {
	User         identity.User
	DirectGroups []DirectRelation
	DirectRoles  []DirectRelation
	// BreakGlass marks the fixed recovery account, a permanent root owner.
	BreakGlass bool
	// Owns lists the domains the user owns.
	Owns []Domain
	// EmailVerified is true once the person proved they receive mail at the
	// current address. Changing the address clears it.
	EmailVerified bool
	// VerificationSentAt is when a still-waiting verification email was sent.
	VerificationSentAt *time.Time
	// HasPassword is true once Grant has set a password for the person.
	HasPassword bool
	// PasswordResetBlockedBy explains, one line per group, why self-service
	// password reset is off for an active person; empty when it is allowed.
	PasswordResetBlockedBy []string
	// Withheld: the person's email address and Linux account were left out,
	// because the reader doesn't manage people.
	Withheld bool
}

type GroupDetail struct {
	Group       groups.Group
	DirectUsers []DirectRelation
	// GrantedGroups are the groups this group gives its members.
	GrantedGroups []GrantRelation
	// GivenBy are the groups and roles that give this group.
	GivenBy []GrantRelation
}

type RoleDetail struct {
	Role          roles.Role
	DirectUsers   []DirectRelation
	GrantedGroups []GrantRelation
}

func (s *Service) ListUsers(ctx context.Context) ([]identity.User, error) {
	return collect(ctx, s.pool, `SELECT `+userColumns+` FROM users ORDER BY lower(username)`, userTargets)
}
func (s *Service) ListGroups(ctx context.Context) ([]groups.Group, error) {
	return collect(ctx, s.pool, `SELECT `+groupColumns+` FROM groups grp ORDER BY grp.name`, groupTargets)
}

// collect scans every row of a query into values through targets.
func collect[T any](ctx context.Context, db queryer, query string, targets func(*T) []any, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := rows.Scan(targets(&v)...); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// collectPage reads one more row than the page holds to learn whether more
// follow.
func collectPage[T any](ctx context.Context, db queryer, query string, targets func(*T) []any, page Page) (PageResult[T], error) {
	values, err := collect(ctx, db, query, targets, page.After, page.Limit+1)
	if err != nil {
		return PageResult[T]{}, err
	}
	result := PageResult[T]{Values: values}
	if result.Values == nil {
		result.Values = []T{}
	}
	if len(result.Values) > page.Limit {
		result.Values = result.Values[:page.Limit]
		result.HasMore = true
	}
	return result, nil
}

func (s *Service) ListUsersPage(ctx context.Context, page Page) (PageResult[identity.User], error) {
	result, err := collectPage(ctx, s.pool, `SELECT `+userColumns+` FROM users WHERE username>$1 ORDER BY username LIMIT $2`, userTargets, page)
	if err != nil {
		return result, err
	}
	may, err := s.mayReadPeople(ctx)
	for i := range result.Values {
		withhold(ctx, &result.Values[i], may)
	}
	return result, err
}

func (s *Service) ListGroupsPage(ctx context.Context, page Page) (PageResult[groups.Group], error) {
	return collectPage(ctx, s.pool, `SELECT `+groupColumns+` FROM groups grp WHERE grp.name>$1 ORDER BY grp.name LIMIT $2`, groupTargets, page)
}

func (s *Service) ListRolesPage(ctx context.Context, page Page) (PageResult[roles.Role], error) {
	return collectPage(ctx, s.pool, `SELECT `+roleColumns+` FROM roles role WHERE role.name>$1 ORDER BY role.name LIMIT $2`, roleTargets, page)
}

// GetUser leaves out a person's email address and Linux account for those
// who may not read them (mayReadPeople).
func (s *Service) GetUser(ctx context.Context, id string) (identity.User, error) {
	v, _, err := s.getUser(ctx, id)
	return v, err
}

// getUser also reports whether it left anything out.
func (s *Service) getUser(ctx context.Context, id string) (identity.User, bool, error) {
	var v identity.User
	err := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE id=$1`, id).Scan(userTargets(&v)...)
	if err != nil {
		return v, false, databaseError(scanNotFound(err, "user"), "user")
	}
	may, err := s.mayReadPeople(ctx)
	if err != nil {
		return v, false, err
	}
	return v, withhold(ctx, &v, may), nil
}
func (s *Service) GetGroup(ctx context.Context, id string) (groups.Group, error) {
	var v groups.Group
	err := s.pool.QueryRow(ctx, `SELECT `+groupColumns+` FROM groups grp WHERE grp.id=$1`, id).Scan(groupTargets(&v)...)
	return v, databaseError(scanNotFound(err, "group"), "group")
}
func (s *Service) GetRole(ctx context.Context, id string) (roles.Role, error) {
	var v roles.Role
	err := s.pool.QueryRow(ctx, `SELECT `+roleColumns+` FROM roles role WHERE role.id=$1`, id).Scan(roleTargets(&v)...)
	return v, databaseError(scanNotFound(err, "role"), "role")
}

func (s *Service) ResolveUserAccess(ctx context.Context, userID string) ([]AccessPath, []AccessPath, error) {
	return s.queryUserAccess(ctx, userID, "", "", 2147483647)
}

func (s *Service) queryUserAccess(ctx context.Context, userID, kind, after string, limit int) ([]AccessPath, []AccessPath, error) {
	return userAccess(ctx, s.pool, userID, kind, after, limit)
}

// userAccess is queryUserAccess in db, a pool or a transaction.
func userAccess(ctx context.Context, db queryer, userID, kind, after string, limit int) ([]AccessPath, []AccessPath, error) {
	rows, err := db.Query(ctx, grantpostgres.ResolveUserAccessQuery(), userID, kind, after, limit)
	if err != nil {
		return nil, nil, databaseError(err, "user")
	}
	defer rows.Close()
	var rolePaths, groupPaths []AccessPath
	for rows.Next() {
		var kind string
		var v AccessPath
		if err := rows.Scan(&kind, &v.ID, &v.Name, &v.Direct, &v.Path, &v.PathTypes); err != nil {
			return nil, nil, err
		}
		if kind == "role" {
			rolePaths = append(rolePaths, v)
		} else {
			groupPaths = append(groupPaths, v)
		}
	}
	return rolePaths, groupPaths, rows.Err()
}

func (s *Service) ResolveUserAccessPage(ctx context.Context, userID, kind string, page Page) (PageResult[AccessPath], error) {
	queryKind := "role"
	if kind == "groups" {
		queryKind = "group"
	}
	roles, groups, err := s.queryUserAccess(ctx, userID, queryKind, page.After, page.Limit+1)
	if err != nil {
		return PageResult[AccessPath]{}, err
	}
	values := roles
	if kind == "groups" {
		values = groups
	}
	result := PageResult[AccessPath]{Values: values}
	if len(result.Values) > page.Limit {
		result.Values = result.Values[:page.Limit]
		result.HasMore = true
	}
	return result, nil
}

func (s *Service) GetUserDetail(ctx context.Context, id string) (UserDetail, error) {
	user, withheld, err := s.getUser(ctx, id)
	if err != nil {
		return UserDetail{}, err
	}
	d := UserDetail{User: user, Withheld: withheld}
	if err = s.pool.QueryRow(ctx, `SELECT u.is_break_glass,COALESCE(security.verified_email_version=security.email_version,false),`+verificationSentAt+`,
		EXISTS(SELECT 1 `+accountstate.PasswordsSinceRetirement+`)
		FROM users u LEFT JOIN account_security_state security ON security.user_id=u.id WHERE u.id=$1`, id).Scan(&d.BreakGlass, &d.EmailVerified, &d.VerificationSentAt, &d.HasPassword); err != nil {
		return d, err
	}
	d.Owns, err = collect(ctx, s.pool, `SELECT `+domainColumns+` FROM domains
		WHERE id IN (SELECT domain_id FROM domain_owners WHERE user_id=$1 AND ended_at IS NULL) ORDER BY path`, domainTargets, id)
	if err != nil {
		return d, err
	}
	d.DirectGroups, err = s.userRelations(ctx, "user_group_memberships", "group_id", "groups", id)
	if err != nil {
		return d, err
	}
	d.DirectRoles, err = s.userRelations(ctx, "user_role_assignments", "role_id", "roles", id)
	if err != nil {
		return d, err
	}
	if user.Kind == UserKindPerson && !d.BreakGlass {
		d.PasswordResetBlockedBy, err = s.PasswordResetBlockedBy(ctx, id)
	}
	if withheld {
		d.EmailVerified, d.VerificationSentAt = false, nil
	}
	return d, err
}

func (s *Service) userRelations(ctx context.Context, table, fk, targetTable, userID string) ([]DirectRelation, error) {
	q := `SELECT rel.id::text,t.id::text,t.name,rel.ends_on FROM ` + table + ` rel JOIN ` + targetTable + ` t ON t.id=rel.` + fk + ` WHERE rel.user_id=$1 AND rel.ended_at IS NULL ORDER BY lower(t.name)`
	rows, err := s.pool.Query(ctx, q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DirectRelation
	for rows.Next() {
		var v DirectRelation
		if err := rows.Scan(&v.ID, &v.OtherID, &v.OtherName, &v.EndsOn); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Service) GetGroupDetail(ctx context.Context, id string) (GroupDetail, error) {
	g, err := s.GetGroup(ctx, id)
	if err != nil {
		return GroupDetail{}, err
	}
	d := GroupDetail{Group: g}
	d.DirectUsers, err = s.resourceUsers(ctx, "user_group_memberships", "group_id", id)
	if err != nil {
		return d, err
	}
	d.GrantedGroups, err = s.grants(ctx, "group_grants", "source_group_id", "granted_group_id", "groups", "groups", id, true)
	if err != nil {
		return d, err
	}
	d.GivenBy, err = s.grants(ctx, "group_grants", "source_group_id", "granted_group_id", "groups", "groups", id, false)
	if err != nil {
		return d, err
	}
	byRoles, err := s.grants(ctx, "role_group_grants", "source_role_id", "granted_group_id", "roles", "groups", id, false)
	d.GivenBy = append(d.GivenBy, byRoles...)
	return d, err
}

func (s *Service) resourceUsers(ctx context.Context, table, fk, id string) ([]DirectRelation, error) {
	rows, err := s.pool.Query(ctx, `SELECT rel.id::text,u.id::text,u.username,rel.ends_on FROM `+table+` rel JOIN users u ON u.id=rel.user_id WHERE rel.`+fk+`=$1 AND rel.ended_at IS NULL ORDER BY lower(u.username)`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DirectRelation
	for rows.Next() {
		var v DirectRelation
		if err := rows.Scan(&v.ID, &v.OtherID, &v.OtherName, &v.EndsOn); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Service) grants(ctx context.Context, table, leftFK, rightFK, leftTable, rightTable, id string, outgoing bool) ([]GrantRelation, error) {
	filter := `e.` + leftFK + `=$1`
	if !outgoing {
		filter = `e.` + rightFK + `=$1`
	}
	q := `SELECT e.id::text,l.id::text,l.name,r.id::text,r.name FROM ` + table + ` e JOIN ` + leftTable + ` l ON l.id=e.` + leftFK + ` JOIN ` + rightTable + ` r ON r.id=e.` + rightFK + ` WHERE ` + filter + ` AND e.ended_at IS NULL ORDER BY lower(l.name),lower(r.name)`
	rows, err := s.pool.Query(ctx, q, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GrantRelation
	for rows.Next() {
		var v GrantRelation
		if err := rows.Scan(&v.ID, &v.SourceID, &v.SourceName, &v.GrantedID, &v.GrantedName); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Service) GetRoleDetail(ctx context.Context, id string) (RoleDetail, error) {
	r, err := s.GetRole(ctx, id)
	if err != nil {
		return RoleDetail{}, err
	}
	d := RoleDetail{Role: r}
	d.DirectUsers, err = s.resourceUsers(ctx, "user_role_assignments", "role_id", id)
	if err != nil {
		return d, err
	}
	d.GrantedGroups, err = s.grants(ctx, "role_group_grants", "source_role_id", "granted_group_id", "roles", "groups", id, true)
	if err != nil {
		return d, err
	}
	return d, err
}

func (s *Service) FindUserByUsername(ctx context.Context, name string) (identity.User, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1`, name).Scan(&id)
	if err != nil {
		return identity.User{}, scanNotFound(err, "user")
	}
	return s.GetUser(ctx, id)
}
func (s *Service) FindGroupByName(ctx context.Context, name string) (groups.Group, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM groups WHERE name=$1`, name).Scan(&id)
	if err != nil {
		return groups.Group{}, scanNotFound(err, "group")
	}
	return s.GetGroup(ctx, id)
}
func (s *Service) FindRoleByName(ctx context.Context, name string) (roles.Role, error) {
	var id string
	err := s.pool.QueryRow(ctx, `SELECT id::text FROM roles WHERE name=$1`, name).Scan(&id)
	if err != nil {
		return roles.Role{}, scanNotFound(err, "role")
	}
	return s.GetRole(ctx, id)
}

func (s *Service) GetUserDetailByUsername(ctx context.Context, username string) (UserDetail, error) {
	v, err := s.FindUserByUsername(ctx, username)
	if err != nil {
		return UserDetail{}, err
	}
	return s.GetUserDetail(ctx, v.ID)
}

func (s *Service) GetGroupDetailByName(ctx context.Context, name string) (GroupDetail, error) {
	v, err := s.FindGroupByName(ctx, name)
	if err != nil {
		return GroupDetail{}, err
	}
	return s.GetGroupDetail(ctx, v.ID)
}

func (s *Service) GetRoleDetailByName(ctx context.Context, name string) (RoleDetail, error) {
	v, err := s.FindRoleByName(ctx, name)
	if err != nil {
		return RoleDetail{}, err
	}
	return s.GetRoleDetail(ctx, v.ID)
}
