package accounts

import (
	"context"
	"slices"
	"testing"
	"time"

	"grant/internal/accountmail"
	"grant/internal/application"
	"grant/internal/change"
)

// Management queues reminders through selfservice: 14 days and 1 day before
// the last day, to people with a confirmed address. The mail worker sends
// each only while the access still ends that day. Messages are captured in
// memory, for the fixture's example.test address.
func TestAccessRemindersReachPeopleWhoseAccessEnds(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	if n, err := app.QueueAccessReminders(ctx); err != nil || n != 0 {
		t.Fatalf("without selfservice: %d %v", n, err)
	}
	app.ConfigureAccessNotices(f.service)

	today := application.Today()
	days := func(n int) *time.Time { d := today.AddDate(0, 0, n); return &d }
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	role, err := app.CreateRole(ctx, application.CreateRole{Name: "r_editor", DisplayName: "Editor",
		Requests: &application.RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1}})
	must("role", err)
	editors, err := app.CreateGroup(ctx, application.CreateGroup{Name: "g_editors", DisplayName: "Editors"})
	must("group", err)
	_, err = app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: role.ID, GrantedGroupID: editors.ID})
	must("role gives group", err)
	service, err := app.CreateService(ctx, application.CreateService{Name: "wiki", DisplayName: "Wiki"})
	must("service", err)
	_, err = app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_editor"})
	must("offer role", err)
	_, err = app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: f.userID, RoleID: role.ID, EndsOn: days(10)})
	must("assign for ten days", err)

	// A group ending tomorrow, and one kept longer through another group.
	ending, err := app.CreateGroup(ctx, application.CreateGroup{Name: "g_ending", DisplayName: "g_ending"})
	must("group", err)
	kept, err := app.CreateGroup(ctx, application.CreateGroup{Name: "g_kept", DisplayName: "Kept"})
	must("group", err)
	parent, err := app.CreateGroup(ctx, application.CreateGroup{Name: "g_parent", DisplayName: "Parent"})
	must("group", err)
	_, err = app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: parent.ID, GrantedGroupID: kept.ID})
	must("parent includes kept", err)
	for _, g := range []struct {
		id  string
		end *time.Time
	}{{ending.ID, days(1)}, {kept.ID, days(1)}, {parent.ID, nil}} {
		_, err = app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: f.userID, GroupID: g.id, EndsOn: g.end})
		must("membership", err)
	}
	// A week-long grant set today gets only the last reminder; these were
	// set a month ago, so each is due now.
	mailSQL(t, f, `UPDATE user_role_assignments SET end_set_at=end_set_at-interval '30 days' WHERE ends_on IS NOT NULL`)
	mailSQL(t, f, `UPDATE user_group_memberships SET end_set_at=end_set_at-interval '30 days' WHERE ends_on IS NOT NULL`)

	// Someone without a confirmed address, and a service account, get none.
	var other, robot string
	must("person", f.pool.QueryRow(ctx, `INSERT INTO users(username,display_name,surname,email,uid_number,home_directory)
		VALUES('unconfirmed','Unconfirmed','Person','unconfirmed@example.test',30002,'/home/unconfirmed') RETURNING id::text`).Scan(&other))
	robotAccount, err := app.CreateUser(ctx, application.CreateUser{Username: "svc_robot", DisplayName: "Robot", Kind: "service"})
	must("service account", err)
	robot = robotAccount.ID
	for _, id := range []string{other, robot} {
		_, err = app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: id, GroupID: ending.ID, EndsOn: days(1)})
		must("membership", err)
	}
	mailSQL(t, f, `UPDATE user_group_memberships SET end_set_at=end_set_at-interval '30 days' WHERE user_id=ANY($1::uuid[])`, []string{other, robot})

	n, err := app.QueueAccessReminders(ctx)
	if err != nil || n != 2 {
		t.Fatalf("queued %d: %v", n, err)
	}
	var recorded, unmailed int
	must("count", f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM access_reminders WHERE user_id=$1),
		(SELECT count(*) FROM access_reminders WHERE user_id=$2 AND workflow_id IS NULL)`, f.userID, other).Scan(&recorded, &unmailed))
	if recorded != 2 || unmailed != 1 {
		t.Fatalf("%d reminders for the person, %d unmailed for the unconfirmed one", recorded, unmailed)
	}
	if n, err := app.QueueAccessReminders(ctx); err != nil || n != 0 {
		t.Fatalf("queued again: %d %v", n, err)
	}
	var events int
	must("events", f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='access_reminder.queued'`).Scan(&events))
	if events != 2 {
		t.Fatalf("%d reminder events", events)
	}

	// She asks to keep the role longer before its email goes, so it says so.
	_, err = app.RequestServiceRole(ctx, f.userID, service.ID, role.ID, "1m", "")
	must("keep it longer", err)
	// The group gets a later last day before its email goes, so it isn't sent.
	mailSQL(t, f, `UPDATE user_group_memberships SET ends_on=ends_on+7 WHERE user_id=$1 AND group_id=$2`, f.userID, ending.ID)
	var sent []accountmail.Message
	capture := sendFunc(func(_ context.Context, m accountmail.Message) error { sent = append(sent, m); return nil })
	for range 3 {
		if _, err := store.Step(ctx, capture); err != nil {
			t.Fatal(err)
		}
	}
	if len(sent) != 1 {
		t.Fatalf("%d emails: %+v", len(sent), sent)
	}
	m := sent[0]
	if m.Purpose != accountmail.NoticeAccessEnding || m.Recipient != "profile@example.test" || m.Access == nil || m.Access.Name != "r_editor" ||
		!m.Access.EndsOn.Equal(*days(10)) || !m.Access.KeepInMyAccount || m.Link != f.config.Origin+"/account/services" ||
		!slices.Equal(m.Access.EndsWith, []string{"g_editors"}) || !m.Access.KeepAsked {
		t.Fatalf("wrong reminder: %+v %+v", m, m.Access)
	}
	var cancelled int
	must("cancelled", f.pool.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE purpose='access_ending_notice' AND state='cancelled'`).Scan(&cancelled))
	if cancelled != 1 {
		t.Fatalf("%d cancelled reminders", cancelled)
	}

	// The new last day starts the reminders again.
	if n, err := app.QueueAccessReminders(ctx); err != nil || n != 1 {
		t.Fatalf("after a new last day: %d %v", n, err)
	}
}

// When an administrator changes a person's email, the previous address hears
// of it if it was confirmed: a notice with no link and without the new
// address. An unconfirmed previous address hears nothing.
func TestAnAdministratorsEmailChangeTellsThePreviousAddress(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	app.ConfigureAccessNotices(f.service)
	move := func(to string) {
		t.Helper()
		var revision int64
		if err := f.pool.QueryRow(ctx, `SELECT revision FROM users WHERE id=$1`, f.userID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		if _, err := app.PatchUser(ctx, application.UserPatch{ID: f.userID, Email: &to, ExpectedRevision: revision}); err != nil {
			t.Fatalf("change the email to %s: %v", to, err)
		}
	}
	var sent []accountmail.Message
	capture := sendFunc(func(_ context.Context, m accountmail.Message) error { sent = append(sent, m); return nil })
	step := func() {
		t.Helper()
		for range 3 {
			if _, err := store.Step(ctx, capture); err != nil {
				t.Fatal(err)
			}
		}
	}

	move("moved@example.test")
	step()
	if len(sent) != 1 {
		t.Fatalf("%d emails: %+v", len(sent), sent)
	}
	if m := sent[0]; m.Purpose != accountmail.NoticeEmailChanged || m.Recipient != "profile@example.test" || m.Link != "" || m.ProposedEmail != "" {
		t.Fatalf("wrong notice: %+v", m)
	}
	// moved@example.test was never confirmed, so it hears nothing.
	move("again@example.test")
	step()
	if len(sent) != 1 {
		t.Fatalf("an unconfirmed address was told: %+v", sent[1:])
	}
}
