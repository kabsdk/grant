package application

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"grant/internal/clock"
)

// SearchHit is one thing a search found. Kind is person, service_account,
// group, role, domain or service; Name is what its page is found by (the
// username, the name, or the domain's ID); Main and Sub are the two names
// shown. Lower Score ranks first.
type SearchHit struct {
	Kind, Name, Main, Sub string
	Score                 int
}

var searchDN = regexp.MustCompile(`^(?:uid|cn)=([^,\s]+)`)

// Search finds accounts, groups, roles, domains and services by name,
// display name, email, UID or GID number, or LDAP DN, and from three letters
// on by description. It returns the best limit hits and how many there are.
func (s *Service) Search(ctx context.Context, query string, limit int) ([]SearchHit, int, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, 0, nil
	}
	dn := ""
	if m := searchDN.FindStringSubmatch(q); m != nil {
		dn = m[1]
	}
	// Only those who may read people's email addresses and UIDs find
	// people by them; anyone finds a service account by its UID.
	may, err := s.mayReadPeople(ctx)
	if err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, `WITH readable AS (
		SELECT usr.kind,usr.username,usr.display_name,usr.is_break_glass,
			CASE WHEN $4 OR usr.kind='service' THEN usr.email ELSE '' END AS email,
			CASE WHEN $4 OR usr.kind='service' THEN usr.uid_number END AS uid_number
		FROM users usr
	), hits(kind,name,main,sub,score) AS (
		SELECT CASE WHEN usr.kind='service' THEN 'service_account' ELSE 'person' END,usr.username,usr.display_name,
			CASE WHEN lower(usr.email)=$1 OR (strpos($1,'@')>0 AND strpos(lower(usr.email),$1)>0) THEN usr.email
				WHEN usr.uid_number::text=$1 THEN 'UID '||$1 WHEN usr.username=$3 THEN 'LDAP entry' ELSE usr.username END,
			CASE WHEN usr.username=$3 THEN -2 WHEN lower(usr.email)=$1 OR usr.uid_number::text=$1 THEN -1
				WHEN starts_with(lower(usr.username),$1) OR starts_with(lower(usr.display_name),$1) THEN 0 ELSE 1 END
		FROM readable usr WHERE NOT usr.is_break_glass AND (usr.username=$3 OR strpos(lower(usr.username),$1)>0 OR strpos(lower(usr.display_name),$1)>0
			OR (strpos($1,'@')>0 AND strpos(lower(usr.email),$1)>0) OR usr.uid_number::text=$1)
		UNION ALL
		SELECT 'group',grp.name,grp.name,CASE WHEN grp.gid_number::text=$1 THEN 'GID '||$1 WHEN grp.name=$3 THEN 'LDAP entry'
				WHEN length($1)>=3 AND strpos(lower(grp.name),$1)=0 AND strpos(lower(grp.display_name),$1)=0 THEN grp.description ELSE grp.display_name END,
			CASE WHEN grp.name=$3 THEN -2 WHEN grp.gid_number::text=$1 THEN -1
				WHEN starts_with(grp.name,$1) OR starts_with(lower(grp.display_name),$1) OR strpos(grp.name,'_'||$1)>0 THEN 0
				WHEN strpos(grp.name,$1)>0 OR strpos(lower(grp.display_name),$1)>0 THEN 1 ELSE 2 END
		FROM groups grp WHERE grp.status<>'retired' AND (grp.name=$3 OR strpos(grp.name,$1)>0 OR strpos(lower(grp.display_name),$1)>0
			OR grp.gid_number::text=$1 OR (length($1)>=3 AND strpos(lower(grp.description),$1)>0))
		UNION ALL
		SELECT 'role',role.name,role.name,CASE WHEN length($1)>=3 AND strpos(lower(role.name),$1)=0 AND strpos(lower(role.display_name),$1)=0
				THEN role.description ELSE role.display_name END,
			CASE WHEN starts_with(role.name,$1) OR starts_with(lower(role.display_name),$1) OR strpos(role.name,'_'||$1)>0 THEN 0
				WHEN strpos(role.name,$1)>0 OR strpos(lower(role.display_name),$1)>0 THEN 1 ELSE 2 END
		FROM roles role WHERE role.status<>'retired' AND (strpos(role.name,$1)>0 OR strpos(lower(role.display_name),$1)>0
			OR (length($1)>=3 AND strpos(lower(role.description),$1)>0))
		UNION ALL
		SELECT 'domain',domain.id::text,domain.display_name,CASE WHEN parent.id IS NULL THEN '' ELSE 'in '||parent.display_name END,
			CASE WHEN starts_with(domain.name,$1) OR starts_with(lower(domain.display_name),$1) THEN 0 ELSE 1 END
		FROM domains domain LEFT JOIN domains parent ON parent.id=domain.parent_id
		WHERE domain.status='active' AND domain.path<>'' AND (strpos(domain.name,$1)>0 OR strpos(lower(domain.display_name),$1)>0)
		UNION ALL
		SELECT 'service',svc.name,svc.display_name,CASE WHEN length($1)>=3 AND strpos(svc.name,$1)=0 AND strpos(lower(svc.display_name),$1)=0
				THEN svc.description ELSE svc.name END,
			CASE WHEN starts_with(svc.name,$1) OR starts_with(lower(svc.display_name),$1) THEN 0
				WHEN strpos(svc.name,$1)>0 OR strpos(lower(svc.display_name),$1)>0 THEN 1 ELSE 2 END
		FROM services svc WHERE strpos(svc.name,$1)>0 OR strpos(lower(svc.display_name),$1)>0
			OR (length($1)>=3 AND strpos(lower(svc.description),$1)>0)
	) SELECT kind,name,main,sub,score,count(*) OVER () FROM hits ORDER BY score,lower(main),name LIMIT $2`, q, limit, dn, may)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	hits, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SearchHit, error) {
		var h SearchHit
		return h, row.Scan(&h.Kind, &h.Name, &h.Main, &h.Sub, &h.Score, &total)
	})
	return hits, total, err
}

// Answer says whether an account has a group or role, and how: what a
// search such as "dave chat" asks.
type Answer struct {
	Username, DisplayName, Target, TargetType string
	// Has is yes, no, or off for an account that is not active.
	Has, How string
	// For an account without it: the request waiting for approval, if any,
	// and whether it may be asked for.
	PendingRequest string
	Requestable    bool
}

// Answers reads a search as an account and a group or role, either way
// round, and says for up to four pairs whether the account has it.
func (s *Service) Answers(ctx context.Context, query string) ([]Answer, error) {
	words := strings.Fields(strings.ToLower(query))
	if len(words) < 2 {
		return nil, nil
	}
	type account struct{ id, username, name, status string }
	type thing struct {
		name, kind  string
		requestable bool
	}
	people := func(w string) ([]account, error) {
		rows, err := s.pool.Query(ctx, `SELECT id::text,username,display_name,status FROM users WHERE NOT is_break_glass AND (username=$1
			OR (NOT EXISTS (SELECT 1 FROM users WHERE username=$1) AND (starts_with(username,$1)
				OR EXISTS (SELECT 1 FROM unnest(string_to_array(lower(display_name),' ')) word WHERE starts_with(word,$1)))))
			ORDER BY username LIMIT 4`, w)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (account, error) {
			var a account
			return a, row.Scan(&a.id, &a.username, &a.name, &a.status)
		})
	}
	things := func(t string) ([]thing, error) {
		joined := strings.ReplaceAll(t, " ", "_")
		rows, err := s.pool.Query(ctx, `SELECT name,kind,requestable FROM (
			SELECT name,'group' AS kind,requestable,display_name FROM groups WHERE status='active'
			UNION ALL SELECT name,'role',requestable,display_name FROM roles WHERE status='active') x,
			LATERAL (SELECT CASE WHEN name=$1 THEN 0 WHEN starts_with(name,$1) OR strpos(name,'_'||$1)>0 THEN 1
				WHEN strpos(name,$1)>0 THEN 2
				WHEN (SELECT bool_and(strpos(lower(display_name),w)>0) FROM unnest($2::text[]) w) THEN 3 ELSE 9 END AS score) s
			WHERE score<9 ORDER BY score,name LIMIT 4`, joined, strings.Fields(t))
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (thing, error) {
			var x thing
			return x, row.Scan(&x.name, &x.kind, &x.requestable)
		})
	}
	type pair struct {
		a account
		x thing
	}
	var pairs []pair
	for _, split := range [][2]string{{words[0], strings.Join(words[1:], " ")}, {words[len(words)-1], strings.Join(words[:len(words)-1], " ")}} {
		ps, err := people(split[0])
		if err != nil {
			return nil, err
		}
		if len(ps) == 0 || len(ps) > 3 {
			continue
		}
		xs, err := things(split[1])
		if err != nil {
			return nil, err
		}
		for _, a := range ps {
			for _, x := range xs {
				dup := false
				for _, p := range pairs {
					dup = dup || (p.a.id == a.id && p.x.name == x.name)
				}
				if !dup {
					pairs = append(pairs, pair{a, x})
				}
			}
		}
	}
	if len(pairs) > 4 {
		pairs = pairs[:4]
	}
	var out []Answer
	paths := map[string]map[string]AccessPath{}
	for _, p := range pairs {
		ans := Answer{Username: p.a.username, DisplayName: p.a.name, Target: p.x.name, TargetType: p.x.kind}
		if p.a.status != "active" {
			ans.Has, ans.How = "off", strings.ToUpper(p.a.status[:1])+p.a.status[1:]+"; has nothing while "+p.a.status
			out = append(out, ans)
			continue
		}
		has, how := false, ""
		if p.x.kind == "role" {
			err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM role_holders holder JOIN roles role ON role.id=holder.role_id
				WHERE holder.user_id=$1 AND role.name=$2)`, p.a.id, p.x.name).Scan(&has)
			if err != nil {
				return nil, err
			}
			how = "Assigned directly"
		} else {
			if paths[p.a.id] == nil {
				result, err := s.ResolveUserAccessPage(ctx, p.a.id, "groups", Page{Limit: 1000})
				if err != nil {
					return nil, err
				}
				paths[p.a.id] = map[string]AccessPath{}
				for _, v := range result.Values {
					paths[p.a.id][v.Name] = v
				}
			}
			if v, ok := paths[p.a.id][p.x.name]; ok {
				has = true
				how = "Directly"
				if len(v.Path) > 2 {
					how = "Through " + strings.Join(v.Path[1:len(v.Path)-1], " › ")
				}
			}
		}
		if has {
			ans.Has, ans.How = "yes", how
		} else {
			ans.Has = "no"
			var asked *string
			err := s.pool.QueryRow(ctx, `SELECT to_char(request.created_at AT TIME ZONE $3,'YYYY-MM-DD'),request.id::text FROM access_requests request
				LEFT JOIN roles role ON role.id=request.target_role_id LEFT JOIN groups grp ON grp.id=request.target_group_id
				WHERE request.status='pending' AND request.subject_user_id=$1 AND COALESCE(role.name,grp.name)=$2 LIMIT 1`, p.a.id, p.x.name, clock.Zone().String()).Scan(&asked, &ans.PendingRequest)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			word := "a member"
			if p.x.kind == "role" {
				word = "assigned"
			}
			switch {
			case asked != nil:
				ans.How = "Asked " + *asked + "; waiting for approval"
			case p.x.requestable:
				ans.How, ans.Requestable = "Not "+word+"; request it", true
			default:
				ans.How = "Not " + word
			}
		}
		out = append(out, ans)
	}
	return out, nil
}

// Suggestion is a name a field may take, with its display name.
type Suggestion struct {
	Value string `json:"v"`
	Label string `json:"l"`
}

// suggestSources are the names each kind of field takes.
var suggestSources = map[string]string{
	"user":        `SELECT username,display_name FROM users WHERE NOT is_break_glass AND status<>'retired'`,
	"person":      `SELECT username,display_name FROM users WHERE NOT is_break_glass AND status<>'retired' AND kind='person'`,
	"group":       `SELECT name,display_name FROM groups WHERE status<>'retired'`,
	"role":        `SELECT name,display_name FROM roles WHERE status<>'retired'`,
	"grantable":   `SELECT name,display_name FROM roles WHERE status='active' AND NOT builtin UNION ALL SELECT name,display_name FROM groups WHERE status='active' AND NOT builtin`,
	"requestable": `SELECT name,display_name FROM roles WHERE status='active' AND NOT builtin AND requestable UNION ALL SELECT name,display_name FROM groups WHERE status='active' AND NOT builtin AND requestable`,
	"service":     `SELECT name,display_name FROM services`,
}

// Suggest lists the names a field of kind may take that contain the query,
// those starting with it first, and how many there are in all.
func (s *Service) Suggest(ctx context.Context, kind, query string, limit int) ([]Suggestion, int, error) {
	source, ok := suggestSources[kind]
	if !ok {
		return nil, 0, &AppError{Kind: KindValidation, Field: "kind", Message: "kind must be user, person, group, role, grantable, requestable or service"}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	rows, err := s.pool.Query(ctx, `SELECT name,display_name,count(*) OVER () FROM (`+source+`) x(name,display_name)
		WHERE strpos(name,$1)>0 OR strpos(lower(display_name),$1)>0
		ORDER BY NOT starts_with(name,$1),NOT (strpos(name,$1)>0),name LIMIT $2`, q, limit)
	if err != nil {
		return nil, 0, err
	}
	total := 0
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Suggestion, error) {
		var x Suggestion
		return x, row.Scan(&x.Value, &x.Label, &total)
	})
	return list, total, err
}
