package main

import (
	"context"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accounts"
	"grant/internal/application"
)

// catalog lets selfservice list services and file requests through
// management's request workflow, without selfservice importing management.
// management is bound to the selfservice pool; see startSelfService.
type catalog struct{ management *application.Service }

func (c catalog) PersonServices(ctx context.Context, userID string) ([]p.CatalogService, error) {
	values, err := c.management.PersonServices(ctx, userID)
	if err != nil {
		return nil, catalogError(err)
	}
	out := make([]p.CatalogService, 0, len(values))
	for _, value := range values {
		service := p.CatalogService{ID: p.ID(value.ID), Name: value.Name, DisplayName: value.DisplayName,
			Description: value.Description, URL: value.URL}
		for _, role := range value.Roles {
			service.Roles = append(service.Roles, p.CatalogRole{ID: p.ID(role.ID), Name: role.Name, DisplayName: role.DisplayName,
				Description: role.Description, State: role.State})
		}
		out = append(out, service)
	}
	return out, nil
}

func (c catalog) PersonRequests(ctx context.Context, userID string) ([]p.CatalogRequest, error) {
	values, err := c.management.PersonRequests(ctx, userID)
	if err != nil {
		return nil, catalogError(err)
	}
	out := make([]p.CatalogRequest, 0, len(values))
	for _, value := range values {
		request := p.CatalogRequest{ID: p.ID(value.ID), Target: value.Target, Status: value.Status,
			CreatedAt: p.Time(value.CreatedAt.UTC().Format(time.RFC3339)), Withdrawable: value.Withdrawable}
		if value.ResolvedAt != nil {
			request.ResolvedAt = p.Time(value.ResolvedAt.UTC().Format(time.RFC3339))
		}
		out = append(out, request)
	}
	return out, nil
}

func (c catalog) RequestServiceRole(ctx context.Context, userID, serviceID, roleID string) error {
	_, err := c.management.RequestServiceRole(ctx, userID, serviceID, roleID)
	return catalogError(err)
}

func (c catalog) WithdrawServiceRequest(ctx context.Context, userID, requestID string) error {
	return catalogError(c.management.WithdrawServiceRequest(ctx, userID, requestID))
}

// catalogError turns management's refusals into selfservice outcomes that
// carry no internal detail.
func catalogError(err error) error {
	switch {
	case err == nil:
		return nil
	case application.IsKind(err, application.KindNotFound):
		return &accounts.Error{Code: "not_found"}
	case application.IsKind(err, application.KindConflict), application.IsKind(err, application.KindValidation),
		application.IsKind(err, application.KindForbidden):
		return &accounts.Error{Code: "state_changed"}
	}
	return err
}
