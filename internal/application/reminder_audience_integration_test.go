package application_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"grant/internal/application"
	"grant/internal/change"
)

// reminderNotices records reminders without emailing anyone.
type reminderNotices struct{ application.AccessNotices }

func (reminderNotices) QueueAccessEndingNotice(context.Context, pgx.Tx, string) (string, error) {
	return "", nil
}

// A reminder offers to keep a role longer in My account only to someone the
// service lets ask.
func TestARemindersKeepLongerFollowsWhoCanAsk(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	app.ConfigureAccessNotices(reminderNotices{})
	admin := as(bootstrapApprover(t, f))
	ends := application.Today().AddDate(0, 0, 10)
	role, err := app.CreateRole(admin, application.CreateRole{Name: "r_editor", DisplayName: "Editor",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1}})
	mustAllow(t, "role", err)
	staff, err := app.CreateGroup(admin, application.CreateGroup{Name: "g_staff", DisplayName: "Staff"})
	mustAllow(t, "group", err)
	service, err := app.CreateService(admin, application.CreateService{Name: "wiki", DisplayName: "Wiki"})
	mustAllow(t, "service", err)
	_, err = app.AddServiceRole(admin, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_editor"})
	mustAllow(t, "offer role", err)
	_, err = app.AddServiceAudience(admin, application.ServiceAudienceCommand{ServiceID: service.ID, GroupName: "g_staff"})
	mustAllow(t, "who can ask", err)
	people := map[string]bool{}
	for _, c := range []struct {
		name  string
		staff bool
	}{{"inside", true}, {"outside", false}} {
		person, err := app.CreateUser(admin, application.CreateUser{Username: c.name, DisplayName: c.name, Email: c.name + "@example.test"})
		mustAllow(t, "person", err)
		people[person.ID] = c.staff
		if c.staff {
			_, err = app.AddUserToGroup(admin, application.UserGroupCommand{UserID: person.ID, GroupID: staff.ID})
			mustAllow(t, "staff", err)
		}
		_, err = app.AssignRoleToUser(admin, application.UserRoleCommand{UserID: person.ID, RoleID: role.ID, EndsOn: &ends})
		mustAllow(t, "assign", err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE user_role_assignments SET end_set_at=end_set_at-interval '30 days'`); err != nil {
		t.Fatal(err)
	}
	if _, err := app.QueueAccessReminders(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Query(ctx, `SELECT user_id::text,keep_in_my_account FROM access_reminders`)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for rows.Next() {
		var id string
		var keep bool
		if err := rows.Scan(&id, &keep); err != nil {
			t.Fatal(err)
		}
		seen++
		if keep != people[id] {
			t.Errorf("a reminder for someone the service lets ask=%t offers keep longer=%t", people[id], keep)
		}
	}
	if seen != 2 {
		t.Fatalf("%d reminders, want 2", seen)
	}
}
