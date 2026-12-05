package application_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"grant/internal/application"

	"github.com/jackc/pgx/v5"
)

// Grant works out who has what in several queries: the one the sync, lists
// and impact previews share, a group's or role's holders, and a person's
// groups. On random catalogs, with includes, roles and disabled entries,
// they all agree, and a preview of disabling something loses exactly what
// disabling it does.
func TestEffectiveAccessQueriesAgree(t *testing.T) {
	for seed := uint64(1); seed <= 6; seed++ {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			checkEffectiveAccess(t, setup(t), rand.New(rand.NewPCG(seed, 0)))
		})
	}
}

type named struct{ id, name string }

func checkEffectiveAccess(t *testing.T, f *fixture, r *rand.Rand) {
	ctx := context.Background()
	var users, groups, roles []named
	for i := range 7 {
		u, err := f.app.CreateUser(ctx, application.CreateUser{Username: fmt.Sprintf("ea_user%d", i), DisplayName: fmt.Sprintf("User %d", i), Email: fmt.Sprintf("ea%d@example.test", i)})
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, named{u.ID, u.Username})
		g, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: fmt.Sprintf("g_ea%d", i), DisplayName: fmt.Sprintf("Group %d", i)})
		if err != nil {
			t.Fatal(err)
		}
		groups = append(groups, named{g.ID, g.Name})
	}
	for i := range 4 {
		role, err := f.app.CreateRole(ctx, application.CreateRole{Name: fmt.Sprintf("r_ea%d", i), DisplayName: fmt.Sprintf("Role %d", i)})
		if err != nil {
			t.Fatal(err)
		}
		roles = append(roles, named{role.ID, role.Name})
	}
	pick := func(list []named) named { return list[r.IntN(len(list))] }
	// Duplicates and includes that would make a loop are refused; the rest
	// make the catalog.
	for range 14 {
		f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: pick(users).id, GroupID: pick(groups).id})
	}
	for range 7 {
		f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: pick(users).id, RoleID: pick(roles).id})
	}
	for range 12 {
		if source, granted := pick(groups), pick(groups); source != granted {
			f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: source.id, GrantedGroupID: granted.id})
		}
	}
	for range 7 {
		f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: pick(roles).id, GrantedGroupID: pick(groups).id})
	}
	for kind, list := range map[string][]named{"user": users, "group": groups, "role": roles} {
		if r.IntN(2) == 0 {
			mustAllow(t, "disable a "+kind, f.setStatus(kind, pick(list).id, "disabled"))
		}
	}
	var everyGroup, everyRole []named
	for _, table := range []string{"groups", "roles"} {
		rows, err := f.pool.Query(ctx, `SELECT id::text,name FROM `+table)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var n named
			if err := rows.Scan(&n.id, &n.name); err != nil {
				t.Fatal(err)
			}
			if table == "groups" {
				everyGroup = append(everyGroup, n)
			} else {
				everyRole = append(everyRole, n)
			}
		}
	}

	// shared lists "user kind name" for everything everyone has, from the
	// shared query.
	shared := func(db querier) []string {
		out, err := collect(ctx, db, application.EffectiveNow+`
			SELECT member.username||' group '||grp.name FROM effective_groups e JOIN users member ON member.id=e.user_id JOIN groups grp ON grp.id=e.group_id
			UNION SELECT member.username||' role '||role.name FROM effective_roles e JOIN users member ON member.id=e.user_id JOIN roles role ON role.id=e.role_id`)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	now := shared(f.pool)

	var viaHolders, viaPerson []string
	for _, g := range everyGroup {
		page, err := f.app.GroupHolders(ctx, g.id, application.HolderFilter{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range page.Rows {
			viaHolders = append(viaHolders, h.Username+" group "+g.name)
		}
	}
	for _, role := range everyRole {
		page, err := f.app.RoleHolders(ctx, role.id, application.HolderFilter{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range page.Rows {
			viaHolders = append(viaHolders, h.Username+" role "+role.name)
			viaPerson = append(viaPerson, h.Username+" role "+role.name)
		}
	}
	for _, u := range users {
		groupAccess, err := f.app.UserGroupAccess(ctx, u.id, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range groupAccess {
			viaPerson = append(viaPerson, u.name+" group "+g.Name)
		}
	}
	slices.Sort(viaHolders)
	slices.Sort(viaPerson)
	if !slices.Equal(now, viaHolders) {
		t.Fatalf("holders disagree with the shared query:\nshared:  %v\nholders: %v", now, viaHolders)
	}
	if !slices.Equal(now, viaPerson) {
		t.Fatalf("a person's groups disagree with the shared query:\nshared: %v\nperson: %v", now, viaPerson)
	}

	// The preview of disabling each active entry loses what disabling it does.
	for kind, list := range map[string][]named{"user": users, "group": everyGroup, "role": everyRole} {
		for _, n := range list {
			var status string
			if err := f.pool.QueryRow(ctx, `SELECT status FROM `+kind+`s WHERE id=$1`, n.id).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if status != "active" {
				continue
			}
			impact, err := f.app.PreviewImpact(ctx, kind, n.name)
			if err != nil {
				t.Fatal(err)
			}
			var previewed []string
			for _, loss := range impact.Losses {
				previewed = append(previewed, loss.Username+" "+loss.Type+" "+loss.Name)
			}
			slices.Sort(previewed)
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `UPDATE `+kind+`s SET status='disabled' WHERE id=$1`, n.id); err != nil {
				tx.Rollback(ctx)
				t.Fatal(err)
			}
			after := shared(tx)
			tx.Rollback(ctx)
			var lost []string
			for _, a := range now {
				if _, found := slices.BinarySearch(after, a); !found {
					lost = append(lost, a)
				}
			}
			if !slices.Equal(previewed, lost) {
				t.Fatalf("disabling %s %s:\npreview: %v\nactual:  %v", kind, n.name, strings.Join(previewed, ", "), strings.Join(lost, ", "))
			}
		}
	}
}

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func collect(ctx context.Context, db querier, query string) ([]string, error) {
	rows, err := db.Query(ctx, query)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
