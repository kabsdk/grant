package accounts

import (
	"context"

	p "grant/internal/accountprotocol"
	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// Catalog is management's service catalog and request workflow, for one
// signed-in person. Requests follow management's rules and approvers; the
// portal never decides or cancels anyone else's request.
type Catalog interface {
	PersonServices(ctx context.Context, userID string) ([]p.CatalogService, error)
	PersonRequests(ctx context.Context, userID string) ([]p.CatalogRequest, error)
	RequestServiceRole(ctx context.Context, userID, serviceID, roleID string) error
	WithdrawServiceRequest(ctx context.Context, userID, requestID string) error
}

// serviceRequestsPerHour bounds request and withdrawal churn from one person.
const serviceRequestsPerHour = 30

func (s *Service) ConfigureCatalog(catalog Catalog) {
	s.catalog = catalog
}

// signedIn resolves the session and returns a context that records the
// person and their session on management's history. counted spends one of
// the person's hourly requests.
func (s *Service) signedIn(ctx context.Context, token p.Secret, counted bool) (context.Context, actor, p.Username, error) {
	if s.catalog == nil {
		return ctx, actor{}, "", denied("mode_disabled")
	}
	var a actor
	var username p.Username
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		if a, err = s.own(ctx, tx, token); err != nil {
			return err
		}
		if counted {
			allowed, err := budget(ctx, tx, "service_request", a.userID, serviceRequestsPerHour, 3600)
			if err != nil {
				return err
			}
			if !allowed {
				return denied("rate_limited")
			}
		}
		return tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1`, a.userID).Scan(&username)
	})
	if err != nil {
		return ctx, a, "", err
	}
	ctx = change.WithCredential(change.WithActor(change.WithSource(ctx, "account"), a.userID), "account_session", a.sessionID)
	return ctx, a, username, nil
}

func (s *Service) Services(ctx context.Context, token p.Secret) (*p.ServiceCatalog, error) {
	ctx, a, username, err := s.signedIn(ctx, token, false)
	if err != nil {
		return nil, err
	}
	services, err := s.catalog.PersonServices(ctx, a.userID)
	if err != nil {
		return nil, err
	}
	requests, err := s.catalog.PersonRequests(ctx, a.userID)
	if err != nil {
		return nil, err
	}
	return &p.ServiceCatalog{Username: username, Services: services, Requests: requests}, nil
}

func (s *Service) RequestServiceRole(ctx context.Context, token p.Secret, request p.ServiceRoleRequest) error {
	if !p.Valid(request) {
		return denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return err
	}
	ctx, a, _, err := s.signedIn(ctx, token, true)
	if err != nil {
		return err
	}
	return s.catalog.RequestServiceRole(ctx, a.userID, string(request.ServiceID), string(request.RoleID))
}

func (s *Service) WithdrawServiceRequest(ctx context.Context, token p.Secret, id p.ID, request p.EmptyMutation) error {
	if !p.ValidID(string(id)) || !p.Valid(request) {
		return denied("invalid_request")
	}
	if err := s.browser(token, p.AccountFamily, request.BrowserContext); err != nil {
		return err
	}
	ctx, a, _, err := s.signedIn(ctx, token, true)
	if err != nil {
		return err
	}
	return s.catalog.WithdrawServiceRequest(ctx, a.userID, string(id))
}
