package accounts

import (
	"context"
	"slices"
	"strconv"
	"testing"

	"grant/internal/accountmail"
	"grant/internal/application"
	"grant/internal/change"
)

// A request emails the nearest people who decide it and have a confirmed
// address: the owners of its domain before those of the domain above. A
// waiting email that was overtaken by a decision is not sent. The decision
// emails who asked. Messages are captured in memory, for example.test
// addresses.
func TestRequestMailsGoToTheNearestApproversAndBack(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	store, err := accountmail.NewStore(f.pool, f.config.Origin)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureVerification(store); err != nil {
		t.Fatal(err)
	}
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	app.ConfigureAccessNotices(f.service)
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, f.userID)
	uid := 30100
	person := func(name string, confirmed bool) string {
		t.Helper()
		var id string
		uid++
		must(name, f.pool.QueryRow(ctx, `INSERT INTO users(username,display_name,surname,email,uid_number,home_directory)
			VALUES($1,$2,'Person',$1||'@example.test',$3,'/home/'||$1) RETURNING id::text`, name, "Person "+name, uid).Scan(&id))
		if confirmed {
			mailSQL(t, f, `UPDATE account_security_state SET verified_email_version=email_version WHERE user_id=$1`, id)
		}
		return id
	}
	top, near := person("chat_top", true), person("bridge_near", true)
	person("bridge_unconfirmed", false)
	person("quiet_unconfirmed", false)
	_, err = app.CreateDomain(ctx, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_top"}})
	must("chat", err)
	_, err = app.CreateDomain(ctx, application.CreateDomain{Parent: "chat", Name: "bridges", DisplayName: "Bridges", Owners: []string{"bridge_near", "bridge_unconfirmed"}})
	must("chat/bridges", err)
	_, err = app.CreateDomain(ctx, application.CreateDomain{Parent: "chat", Name: "quiet", DisplayName: "Quiet", Owners: []string{"quiet_unconfirmed"}})
	must("chat/quiet", err)
	for _, g := range []struct{ name, domain string }{{"g_bridge", "chat/bridges"}, {"g_bridge_two", "chat/bridges"}, {"g_quiet", "chat/quiet"}} {
		_, err := app.CreateGroup(ctx, application.CreateGroup{Name: g.name, Domain: g.domain, DisplayName: g.name})
		must(g.name, err)
	}
	ask := func(group string) application.AccessRequest {
		t.Helper()
		key := "mail-" + group + strconv.Itoa(uid)
		r, _, err := app.CreateAccessRequest(ctx, application.CreateAccessRequest{RequesterUserID: f.userID, TargetType: "group", TargetName: group,
			Reason: "For the bridge.", Duration: "1m", IdempotencyKey: key, RequestHash: key})
		must("ask for "+group, err)
		return r
	}
	notified := func(request string) []string {
		t.Helper()
		rows, err := f.pool.Query(ctx, `SELECT notice.kind||' '||u.username FROM request_notices notice JOIN users u ON u.id=notice.user_id
			WHERE notice.access_request_id=$1 ORDER BY 1`, request)
		must("notices", err)
		var out []string
		for rows.Next() {
			var s string
			must("scan", rows.Scan(&s))
			out = append(out, s)
		}
		return out
	}
	bridge, quiet, overtaken := ask("g_bridge"), ask("g_quiet"), ask("g_bridge_two")
	if got := notified(bridge.ID); !slices.Equal(got, []string{"waiting bridge_near"}) {
		t.Fatal("the bridge's owners:", got)
	}
	if got := notified(quiet.ID); !slices.Equal(got, []string{"waiting chat_top"}) {
		t.Fatal("nobody near with a confirmed address, so the owner above:", got)
	}
	_, _, err = app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: overtaken.ID, ApproverUserID: near, Decision: "reject", Reason: "Use g_bridge."})
	must("decide before the email goes", err)

	var sent []accountmail.Message
	capture := sendFunc(func(_ context.Context, m accountmail.Message) error { sent = append(sent, m); return nil })
	step := func() {
		t.Helper()
		sent = nil
		for range 10 {
			if _, err := store.Step(ctx, capture); err != nil {
				t.Fatal(err)
			}
		}
	}
	step()
	byRecipient := map[string]accountmail.Message{}
	for _, m := range sent {
		byRecipient[m.Recipient+" "+m.Purpose] = m
	}
	if len(sent) != 3 {
		t.Fatalf("%d emails: %+v", len(sent), sent)
	}
	m := byRecipient["bridge_near@example.test "+accountmail.NoticeRequestWaiting]
	if m.Request == nil || m.Request.Target != "g_bridge" || m.Request.Reason != "For the bridge." || m.Request.Duration != "1m" ||
		m.Link != f.config.Origin+"/account/approvals/"+bridge.ID {
		t.Fatalf("waiting email to the bridge's owner: %+v", m)
	}
	if m = byRecipient["chat_top@example.test "+accountmail.NoticeRequestWaiting]; m.Request == nil || m.Request.Target != "g_quiet" {
		t.Fatalf("waiting email to the owner above: %+v", m)
	}
	m = byRecipient["profile@example.test "+accountmail.NoticeRequestDecided]
	if m.Request == nil || m.Request.Status != "rejected" || m.Request.Answer != "Use g_bridge." || m.Request.DecidedBy != "Person bridge_near" ||
		m.Link != f.config.Origin+"/account/requests/"+overtaken.ID {
		t.Fatalf("the rejection: %+v %+v", m, m.Request)
	}

	_, _, err = app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: quiet.ID, ApproverUserID: top, Decision: "approve", Duration: "1w"})
	must("approve", err)
	step()
	if len(sent) != 1 || sent[0].Recipient != "profile@example.test" || sent[0].Request.Status != "approved" || !sent[0].Request.Shortened ||
		sent[0].Request.EndsOn == nil || sent[0].Request.Duration != "1m" {
		t.Fatalf("the approval: %+v", sent)
	}
	var accepted, cancelled int
	must("outbox", f.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='accepted'),count(*) FILTER (WHERE state='cancelled')
		FROM account_mail_outbox WHERE purpose IN ('request_waiting_notice','request_decided_notice')`).Scan(&accepted, &cancelled))
	if accepted != 4 || cancelled != 1 {
		t.Fatalf("%d request emails accepted, %d cancelled", accepted, cancelled)
	}

	// However many decide it, a request emails at most ten of them.
	var owners []string
	for i := range 12 {
		name := "crowd_" + strconv.Itoa(10+i)
		person(name, true)
		owners = append(owners, name)
	}
	_, err = app.CreateDomain(ctx, application.CreateDomain{Name: "crowd", DisplayName: "Crowd", Owners: owners})
	must("crowd", err)
	_, err = app.CreateGroup(ctx, application.CreateGroup{Name: "g_crowd", Domain: "crowd", DisplayName: "g_crowd"})
	must("g_crowd", err)
	if got := notified(ask("g_crowd").ID); len(got) != 10 || got[0] != "waiting crowd_10" || got[9] != "waiting crowd_19" {
		t.Fatal("the crowd:", got)
	}
}
