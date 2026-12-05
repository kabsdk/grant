package application

import (
	"context"
	"strings"
)

// The management lists: one query each, with the counts a row shows, so a
// list stays quick with thousands of accounts. Anyone signed in to
// management may read them, as with the API's list endpoints.

// ListFilter narrows a list. Query matches names, display names and, for
// people, email addresses, case-insensitively. Status is active, disabled or
// retired; empty means every status except retired, unless Retired is set.
// Requests is yes, no, limited (has a time limit) or empty. Owners keeps
// people who own a domain.
type ListFilter struct {
	Query, Status, Requests string
	Owners, Retired         bool
	Offset, Limit           int
}

func likePattern(q string) string {
	q = strings.ToLower(strings.TrimSpace(q))
	q = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
	return "%" + q + "%"
}

// effectiveNow is effectiveAccess with nothing switched off: every active
// user's groups and roles as they are, without query parameters.
var effectiveNow = `WITH RECURSIVE ` + strings.NewReplacer("$1::uuid[]", "'{}'::uuid[]", "$2::uuid[]", "'{}'::uuid[]", "$3::uuid[]", "'{}'::uuid[]").Replace(effectiveAccess)

type PersonRow struct {
	ID, Username, DisplayName, Email, Status string
	Groups                                   int
}

// PeoplePage is one page of people, how many match, and how many people have
// each status (the filter's counts ignore the status filter itself).
type PeoplePage struct {
	Rows     []PersonRow
	Total    int
	ByStatus map[string]int
	// Emails: the reader may see email addresses, and find people by them.
	Emails bool
}

func (s *Service) ListPeople(ctx context.Context, f ListFilter) (PeoplePage, error) {
	out := PeoplePage{ByStatus: map[string]int{}}
	var err error
	if out.Emails, err = s.mayReadPeople(ctx); err != nil {
		return out, err
	}
	// $3: the reader may see email addresses, and find people by them.
	where := `users.kind='person' AND NOT users.is_break_glass
		AND ($1='%%' OR lower(users.username) LIKE $1 OR lower(users.display_name) LIKE $1 OR $3 AND lower(users.email) LIKE $1)
		AND ($2=false OR EXISTS (SELECT 1 FROM domain_owners owner JOIN domains d ON d.id=owner.domain_id AND d.status='active' WHERE owner.user_id=users.id AND owner.ended_at IS NULL))`
	pattern := likePattern(f.Query)
	rows, err := s.pool.Query(ctx, `SELECT users.status,count(*) FROM users WHERE `+where+` GROUP BY 1`, pattern, f.Owners, out.Emails)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			rows.Close()
			return out, err
		}
		out.ByStatus[status] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	for status, n := range out.ByStatus {
		if f.Status == status || (f.Status == "" && (status != "retired" || f.Retired)) {
			out.Total += n
		}
	}
	rows, err = s.pool.Query(ctx, effectiveNow+`, page AS (
			SELECT users.id,users.username,users.display_name,CASE WHEN $3 THEN users.email ELSE '' END AS email,users.status FROM users
			WHERE `+where+` AND ($4='' AND (users.status<>'retired' OR $7) OR users.status=$4)
			ORDER BY lower(users.display_name),users.username OFFSET $5 LIMIT $6)
		SELECT page.id::text,page.username,page.display_name,page.email,page.status,
			(SELECT count(*) FROM effective_groups e WHERE e.user_id=page.id)
		FROM page ORDER BY lower(page.display_name),page.username`,
		pattern, f.Owners, out.Emails, f.Status, f.Offset, f.Limit, f.Retired)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r PersonRow
		if err := rows.Scan(&r.ID, &r.Username, &r.DisplayName, &r.Email, &r.Status, &r.Groups); err != nil {
			return out, err
		}
		out.Rows = append(out.Rows, r)
	}
	return out, rows.Err()
}

// AccountRow is a service account in its domain.
type AccountRow struct {
	ID, Username, DisplayName, Domain, Status string
	Groups                                    int
}

// AccountList is every service account that matches, for a list by domain,
// and how many have each status.
type AccountList struct {
	Rows     []AccountRow
	ByStatus map[string]int
}

func (s *Service) ListServiceAccounts(ctx context.Context, f ListFilter) (AccountList, error) {
	out := AccountList{ByStatus: map[string]int{}}
	rows, err := s.pool.Query(ctx, effectiveNow+`
		SELECT users.id::text,users.username,users.display_name,COALESCE(d.path,''),users.status,
			(SELECT count(*) FROM effective_groups e WHERE e.user_id=users.id)
		FROM users LEFT JOIN domains d ON d.id=users.domain_id
		WHERE users.kind='service' AND ($1='%%' OR lower(users.username) LIKE $1 OR lower(users.display_name) LIKE $1)
		ORDER BY users.username`, likePattern(f.Query))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var r AccountRow
		if err := rows.Scan(&r.ID, &r.Username, &r.DisplayName, &r.Domain, &r.Status, &r.Groups); err != nil {
			return out, err
		}
		out.ByStatus[r.Status]++
		if f.Status == r.Status || (f.Status == "" && (r.Status != "retired" || f.Retired)) {
			out.Rows = append(out.Rows, r)
		}
	}
	return out, rows.Err()
}

// CatalogRow is a group or role in a list: its domain, its request setting
// and how many accounts have it through anything (Everyone for the built-in
// ones every account has).
type CatalogRow struct {
	ID, Name, DisplayName, Domain, Status string
	Builtin, Requestable, Everyone        bool
	ApprovalsRequired, Members            int
}

func (s *Service) ListGroupRows(ctx context.Context, f ListFilter) ([]CatalogRow, error) {
	rows, err := s.pool.Query(ctx, effectiveNow+`
		SELECT grp.id::text,grp.name,grp.display_name,COALESCE(d.path,''),grp.status,grp.builtin OR grp.protected,grp.requestable,
			grp.name='g_iam_user',grp.approvals_required,(SELECT count(*) FROM effective_groups e WHERE e.group_id=grp.id)
		FROM groups grp LEFT JOIN domains d ON d.id=grp.domain_id
		WHERE ($1='%%' OR lower(grp.name) LIKE $1 OR lower(grp.display_name) LIKE $1)
			AND ($2='' OR ($2='limited' AND grp.time_limit IS NOT NULL) OR ($2<>'limited' AND ($2='yes')=grp.requestable)) AND (grp.status<>'retired' OR $3)
		ORDER BY grp.name`, likePattern(f.Query), f.Requests, f.Retired)
	if err != nil {
		return nil, err
	}
	return scanCatalogRows(rows)
}

func (s *Service) ListRoleRows(ctx context.Context, f ListFilter) ([]CatalogRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT role.id::text,role.name,role.display_name,COALESCE(d.path,''),role.status,role.builtin,role.requestable,
			role.builtin AND role.name='r_iam_user',role.approvals_required,
			(SELECT count(*) FROM role_holders holder JOIN users member ON member.id=holder.user_id AND member.status='active' WHERE holder.role_id=role.id)
		FROM roles role LEFT JOIN domains d ON d.id=role.domain_id
		WHERE ($1='%%' OR lower(role.name) LIKE $1 OR lower(role.display_name) LIKE $1)
			AND ($2='' OR ($2='limited' AND role.time_limit IS NOT NULL) OR ($2<>'limited' AND ($2='yes')=role.requestable)) AND (role.status<>'retired' OR $3)
		ORDER BY role.name`, likePattern(f.Query), f.Requests, f.Retired)
	if err != nil {
		return nil, err
	}
	return scanCatalogRows(rows)
}

func scanCatalogRows(rows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}) ([]CatalogRow, error) {
	defer rows.Close()
	var out []CatalogRow
	for rows.Next() {
		var r CatalogRow
		if err := rows.Scan(&r.ID, &r.Name, &r.DisplayName, &r.Domain, &r.Status, &r.Builtin, &r.Requestable, &r.Everyone, &r.ApprovalsRequired, &r.Members); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Inclusions maps each role to the groups it gives and each group to the
// groups it includes, by name, between groups and roles that are not retired.
type Inclusions struct {
	RoleGives, GroupIncludes map[string][]string
}

func (s *Service) ListInclusions(ctx context.Context) (Inclusions, error) {
	rows, err := s.pool.Query(ctx, `SELECT 'role',source.name,granted.name FROM role_group_grants edge
			JOIN roles source ON source.id=edge.source_role_id AND source.status<>'retired'
			JOIN groups granted ON granted.id=edge.granted_group_id AND granted.status<>'retired'
			WHERE edge.ended_at IS NULL
		UNION ALL SELECT 'group',source.name,granted.name FROM group_grants edge
			JOIN groups source ON source.id=edge.source_group_id AND source.status<>'retired'
			JOIN groups granted ON granted.id=edge.granted_group_id AND granted.status<>'retired'
			WHERE edge.ended_at IS NULL
		ORDER BY 1,2,3`)
	if err != nil {
		return Inclusions{}, err
	}
	defer rows.Close()
	out := Inclusions{RoleGives: map[string][]string{}, GroupIncludes: map[string][]string{}}
	for rows.Next() {
		var kind, source, granted string
		if err := rows.Scan(&kind, &source, &granted); err != nil {
			return Inclusions{}, err
		}
		if kind == "role" {
			out.RoleGives[source] = append(out.RoleGives[source], granted)
		} else {
			out.GroupIncludes[source] = append(out.GroupIncludes[source], granted)
		}
	}
	return out, rows.Err()
}

// CountUserGroups is how many groups a user has now, through anything.
func (s *Service) CountUserGroups(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, effectiveNow+` SELECT count(*) FROM effective_groups WHERE user_id=$1::uuid`, userID).Scan(&n)
	return n, err
}

// CatalogEntry names a group or role for a tree of what gives what.
type CatalogEntry struct {
	DisplayName, Status, Domain string
	Builtin                     bool
}

// CatalogIndex has every group and role by name, the roles under "r:" and
// the groups under "g:".
func (s *Service) CatalogIndex(ctx context.Context) (map[string]CatalogEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT 'g:'||grp.name,grp.display_name,grp.status,COALESCE(d.path,''),grp.builtin OR grp.protected
			FROM groups grp LEFT JOIN domains d ON d.id=grp.domain_id
		UNION ALL SELECT 'r:'||role.name,role.display_name,role.status,COALESCE(d.path,''),role.builtin
			FROM roles role LEFT JOIN domains d ON d.id=role.domain_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CatalogEntry{}
	for rows.Next() {
		var key string
		var e CatalogEntry
		if err := rows.Scan(&key, &e.DisplayName, &e.Status, &e.Domain, &e.Builtin); err != nil {
			return nil, err
		}
		out[key] = e
	}
	return out, rows.Err()
}

// ServiceRow is a service in a list.
type ServiceRow struct {
	ID, Name, DisplayName, URL, Domain, Status string
	Roles                                      int
}

func (s *Service) ListServiceRows(ctx context.Context, f ListFilter) ([]ServiceRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT svc.id::text,svc.name,svc.display_name,svc.url,COALESCE(d.path,''),svc.status,
			(SELECT count(*) FROM service_roles sr JOIN roles role ON role.id=sr.role_id AND role.status='active' WHERE sr.service_id=svc.id)
		FROM services svc LEFT JOIN domains d ON d.id=svc.domain_id
		WHERE ($1='%%' OR lower(svc.name) LIKE $1 OR lower(svc.display_name) LIKE $1)
		ORDER BY lower(svc.display_name),svc.name`, likePattern(f.Query))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServiceRow
	for rows.Next() {
		var r ServiceRow
		if err := rows.Scan(&r.ID, &r.Name, &r.DisplayName, &r.URL, &r.Domain, &r.Status, &r.Roles); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DomainRow is a domain in the domain tree: its own owners (usernames), and
// how many active groups, roles, services and service accounts it holds.
type DomainRow struct {
	ID, Path, Name, DisplayName, Status    string
	Builtin                                bool
	Owners                                 []string
	Groups, Roles, Services, Accounts, Sub int
}

func (s *Service) ListDomainRows(ctx context.Context) ([]DomainRow, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.id::text,d.path,d.name,d.display_name,d.status,d.builtin,
			ARRAY(SELECT usr.username FROM domain_owners owner JOIN users usr ON usr.id=owner.user_id
				WHERE owner.domain_id=d.id AND owner.ended_at IS NULL ORDER BY usr.username),
			(SELECT count(*) FROM groups g WHERE g.domain_id=d.id AND g.status<>'retired'),
			(SELECT count(*) FROM roles r WHERE r.domain_id=d.id AND r.status<>'retired'),
			(SELECT count(*) FROM services v WHERE v.domain_id=d.id),
			(SELECT count(*) FROM users u WHERE u.domain_id=d.id AND u.kind='service' AND u.status<>'retired'),
			(SELECT count(*) FROM domains c WHERE c.parent_id=d.id AND c.status<>'retired')
		FROM domains d ORDER BY d.path`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DomainRow
	for rows.Next() {
		var r DomainRow
		if err := rows.Scan(&r.ID, &r.Path, &r.Name, &r.DisplayName, &r.Status, &r.Builtin, &r.Owners,
			&r.Groups, &r.Roles, &r.Services, &r.Accounts, &r.Sub); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
