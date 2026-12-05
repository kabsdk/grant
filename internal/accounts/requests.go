package accounts

import (
	"context"

	p "grant/internal/accountprotocol"
)

// RequestNav counts what My account's menu shows.
func (s *Service) RequestNav(ctx context.Context, token p.Secret) (*p.RequestNav, error) {
	ctx, a, username, err := s.signedIn(ctx, token, false)
	if err != nil {
		return nil, err
	}
	nav, err := s.catalog.RequestNav(ctx, a.userID)
	nav.Username = username
	return &nav, err
}

// Requests lists a page of the person's own requests, or of the requests
// they decide.
func (s *Service) Requests(ctx context.Context, token p.Secret, query p.RequestQuery) (*p.RequestList, error) {
	if !p.Valid(query) {
		return nil, denied("invalid_request")
	}
	ctx, a, _, err := s.signedIn(ctx, token, false)
	if err != nil {
		return nil, err
	}
	list, err := s.catalog.PersonRequestList(ctx, a.userID, query, p.RequestPageSize)
	return &list, err
}

// Request reads one request the person may see. Approving one that gives
// rights in Grant takes their password, which needs the directory's
// password check; without it they decide such requests in management.
func (s *Service) Request(ctx context.Context, token p.Secret, id p.ID) (*p.RequestDetail, error) {
	if !p.ValidID(string(id)) {
		return nil, denied("not_found")
	}
	ctx, a, _, err := s.signedIn(ctx, token, false)
	if err != nil {
		return nil, err
	}
	detail, err := s.catalog.PersonRequest(ctx, a.userID, string(id))
	if err != nil {
		return nil, err
	}
	detail.PasswordUnavailable = detail.NeedsPassword && s.verifier == nil
	return &detail, nil
}

// DecideRequest approves or rejects a request the person may decide. An
// approval that gives rights in Grant is confirmed with their password
// first, as a change of their own email address is.
func (s *Service) DecideRequest(ctx context.Context, token p.Secret, id p.ID, decision p.RequestDecision) (*p.DecisionOutcome, error) {
	if !p.ValidID(string(id)) || !p.Valid(decision) {
		return nil, denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, decision.BrowserContext); err != nil {
		return nil, err
	}
	signed, a, _, err := s.signedIn(ctx, token, false)
	if err != nil {
		return nil, err
	}
	detail, err := s.catalog.PersonRequest(signed, a.userID, string(id))
	if err != nil {
		return nil, err
	}
	if decision.Decision == "approve" && detail.NeedsPassword {
		if decision.Password == "" {
			return nil, denied("fresh_authentication_required")
		}
		if _, err := s.checkCurrentPassword(ctx, token, decision.Password, decision.BrowserContext.ClientIP); err != nil {
			return nil, err
		}
	}
	decision.Password = ""
	outcome, err := s.catalog.DecideRequest(signed, a.userID, string(id), decision)
	return &outcome, err
}
