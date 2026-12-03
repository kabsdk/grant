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
}

func (c *recordingCatalog) note(ctx context.Context, userID string) {
	kind, session := change.Credential(ctx)
	c.users, c.sources, c.actors = append(c.users, userID), append(c.sources, change.Source(ctx)), append(c.actors, change.Actor(ctx))
	c.sessions = append(c.sessions, kind+":"+session)
}
func (c *recordingCatalog) PersonServices(ctx context.Context, userID string) ([]p.CatalogService, error) {
	c.note(ctx, userID)
	return []p.CatalogService{{ID: "00000000-0000-7000-8000-000000000001", DisplayName: "Matrix"}}, nil
}
func (c *recordingCatalog) PersonRequests(ctx context.Context, userID string) ([]p.CatalogRequest, error) {
	c.note(ctx, userID)
	return []p.CatalogRequest{{ID: "00000000-0000-7000-8000-000000000003", Target: "Matrix user", Status: "pending", Withdrawable: true}}, nil
}
func (c *recordingCatalog) RequestServiceRole(ctx context.Context, userID, _, _ string) error {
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
	if err != nil || out.Username != "profile_person" || len(out.Services) != 1 || len(out.Requests) != 1 {
		t.Fatal("catalog:", out, err)
	}
	if _, err := f.service.Services(ctx, p.Secret(strings.Repeat("A", 43))); err == nil {
		t.Fatal("catalog without a session")
	}
	request := p.ServiceRoleRequest{ServiceID: "00000000-0000-7000-8000-000000000001", RoleID: "00000000-0000-7000-8000-000000000002",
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
	// Requests and withdrawals share an hourly allowance per person.
	for range serviceRequestsPerHour - 2 {
		if err := f.service.RequestServiceRole(ctx, credential.Token, request); err != nil {
			t.Fatal(err)
		}
	}
	code(t, f.service.RequestServiceRole(ctx, credential.Token, request), "rate_limited")
	// Listing calls the catalog twice (services, requests) and is not counted.
	if calls := len(catalog.users); calls != serviceRequestsPerHour+2 {
		t.Fatal("refused request reached management:", calls)
	}
}
