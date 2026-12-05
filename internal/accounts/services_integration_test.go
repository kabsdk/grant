package accounts

import (
	"context"
	"strings"
	"testing"

	p "grant/internal/accountprotocol"
	"grant/internal/change"
)

type recordingCatalog struct {
	users, sources, actors, sessions []string
	// rights makes the request one whose approval gives rights in Grant.
	rights    bool
	decisions []p.RequestDecision
}

func (c *recordingCatalog) note(ctx context.Context, userID string) {
	kind, session := change.Credential(ctx)
	c.users, c.sources, c.actors = append(c.users, userID), append(c.sources, change.Source(ctx)), append(c.actors, change.Actor(ctx))
	c.sessions = append(c.sessions, kind+":"+session)
}
func (c *recordingCatalog) PersonServices(ctx context.Context, userID string) ([]p.CatalogService, error) {
	c.note(ctx, userID)
	return []p.CatalogService{{ID: "00000000-0000-7000-8000-000000000001", DisplayName: "Matrix", CanAsk: true}}, nil
}
func (c *recordingCatalog) PersonAccess(context.Context, string) ([]p.Holding, error) {
	return []p.Holding{{Kind: "group", ID: "00000000-0000-7000-8000-000000000002", Name: "g_wiki", DisplayName: "Wiki"}}, nil
}
func (c *recordingCatalog) RequestNav(ctx context.Context, userID string) (p.RequestNav, error) {
	c.note(ctx, userID)
	return p.RequestNav{Mine: 1, Waiting: 2, Approver: true}, nil
}
func (c *recordingCatalog) PersonRequestList(ctx context.Context, userID string, query p.RequestQuery, limit int) (p.RequestList, error) {
	c.note(ctx, userID)
	return p.RequestList{Requests: []p.RequestSummary{{ID: "00000000-0000-7000-8000-000000000003", Target: "Matrix user", Status: "pending"}}, Total: limit}, nil
}
func (c *recordingCatalog) PersonRequest(ctx context.Context, userID, requestID string) (p.RequestDetail, error) {
	c.note(ctx, userID)
	return p.RequestDetail{Request: p.RequestSummary{ID: p.ID(requestID), Status: "pending"}, CanDecide: true, NeedsPassword: c.rights}, nil
}
func (c *recordingCatalog) DecideRequest(ctx context.Context, userID, _ string, decision p.RequestDecision) (p.DecisionOutcome, error) {
	c.note(ctx, userID)
	c.decisions = append(c.decisions, decision)
	return p.DecisionOutcome{}, nil
}
func (c *recordingCatalog) RequestServiceRole(ctx context.Context, userID, _, _, _, _ string) error {
	c.note(ctx, userID)
	return nil
}
func (c *recordingCatalog) WithdrawServiceRequest(ctx context.Context, userID, _ string) error {
	c.note(ctx, userID)
	return nil
}

func TestServicesActForTheSignedInPersonOnly(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	if _, err := f.service.Services(ctx, credential.Token); err == nil {
		t.Fatal("services without a catalog")
	}
	catalog := &recordingCatalog{}
	f.service.ConfigureCatalog(catalog)
	out, err := f.service.Services(ctx, credential.Token)
	if err != nil || out.Username != "profile_person" || len(out.Services) != 1 {
		t.Fatal("catalog:", out, err)
	}
	if _, err := f.service.Services(ctx, p.Secret(strings.Repeat("A", 43))); err == nil {
		t.Fatal("catalog without a session")
	}
	request := p.ServiceRoleRequest{ServiceID: "00000000-0000-7000-8000-000000000001", RoleID: "00000000-0000-7000-8000-000000000002", Duration: "3m",
		BrowserContext: f.browser(p.Secret(strings.Repeat("A", 43)))}
	code(t, f.service.RequestServiceRole(ctx, credential.Token, request), "csrf_invalid")
	request.BrowserContext = f.browser(credential.CSRFToken)
	if err := f.service.RequestServiceRole(ctx, credential.Token, request); err != nil {
		t.Fatal("request:", err)
	}
	if err := f.service.WithdrawServiceRequest(ctx, credential.Token, "00000000-0000-7000-8000-000000000003", p.EmptyMutation{BrowserContext: f.browser(credential.CSRFToken)}); err != nil {
		t.Fatal("withdraw:", err)
	}
	for i, user := range catalog.users {
		if user != f.userID || catalog.actors[i] != f.userID || catalog.sources[i] != "account" || !strings.HasPrefix(catalog.sessions[i], "account_session:") {
			t.Fatalf("call %d did not act as the signed-in person: %v %v %v %v", i, catalog.users, catalog.actors, catalog.sources, catalog.sessions)
		}
	}
	// Withdrawals have an hourly allowance per person. Requests are paced
	// by management, however they are made.
	withdraw := func() error {
		return f.service.WithdrawServiceRequest(ctx, credential.Token, "00000000-0000-7000-8000-000000000003", p.EmptyMutation{BrowserContext: f.browser(credential.CSRFToken)})
	}
	for range serviceRequestsPerHour - 1 {
		if err := withdraw(); err != nil {
			t.Fatal(err)
		}
	}
	code(t, withdraw(), "rate_limited")
	// Listing calls the catalog once and is not counted.
	if calls := len(catalog.users); calls != serviceRequestsPerHour+2 {
		t.Fatal("refused withdrawal reached management:", calls)
	}
}

// Decisions act for the signed-in person. Approving a request that gives
// rights in Grant takes their password first; a wrong or missing one never
// reaches management, and the password itself never does.
func TestDecisionsTakeThePasswordForGrantRights(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	catalog := &recordingCatalog{}
	f.service.ConfigureCatalog(catalog)
	const id = "00000000-0000-7000-8000-000000000003"
	nav, err := f.service.RequestNav(ctx, credential.Token)
	if err != nil || nav.Username != "profile_person" || nav.Waiting != 2 || !nav.Approver {
		t.Fatal("nav:", nav, err)
	}
	list, err := f.service.Requests(ctx, credential.Token, p.RequestQuery{View: "waiting", Query: "matrix"})
	if err != nil || len(list.Requests) != 1 || list.Total != p.RequestPageSize {
		t.Fatal("list:", list, err)
	}
	for _, bad := range []p.RequestQuery{{View: "all"}, {View: "waiting", Query: strings.Repeat("q", p.MaxQuery+1)}, {View: "byme", Offset: -1}} {
		if _, err := f.service.Requests(ctx, credential.Token, bad); err == nil {
			t.Fatal("list accepted", bad)
		}
	}
	decide := func(d p.RequestDecision) error {
		d.BrowserContext = f.browser(credential.CSRFToken)
		_, err := f.service.DecideRequest(ctx, credential.Token, id, d)
		return err
	}
	code(t, decide(p.RequestDecision{Decision: "reject"}), "invalid_request")
	code(t, decide(p.RequestDecision{Decision: "approve", Reason: "Fine."}), "invalid_request")
	if err := decide(p.RequestDecision{Decision: "approve", Duration: "1m"}); err != nil || len(catalog.decisions) != 1 {
		t.Fatal("approve:", err)
	}
	catalog.rights = true
	detail, err := f.service.Request(ctx, credential.Token, id)
	if err != nil || !detail.NeedsPassword || detail.PasswordUnavailable {
		t.Fatal("detail:", detail, err)
	}
	code(t, decide(p.RequestDecision{Decision: "approve"}), "fresh_authentication_required")
	code(t, decide(p.RequestDecision{Decision: "approve", Password: "wrong"}), "authentication_failed")
	if len(catalog.decisions) != 1 {
		t.Fatal("an approval without the password reached management")
	}
	if err := decide(p.RequestDecision{Decision: "approve", Password: "  é 🔑 � correct  "}); err != nil || len(catalog.decisions) != 2 || catalog.decisions[1].Password != "" {
		t.Fatal("approve with the password:", err, catalog.decisions)
	}
	if err := decide(p.RequestDecision{Decision: "reject", Reason: "Ask for the editor role instead."}); err != nil || len(catalog.decisions) != 3 {
		t.Fatal("a rejection takes no password:", err)
	}
	for i, user := range catalog.users {
		if user != f.userID || catalog.actors[i] != f.userID || catalog.sources[i] != "account" {
			t.Fatalf("call %d did not act as the signed-in person", i)
		}
	}
}
