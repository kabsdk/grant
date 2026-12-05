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
			Description: value.Description, URL: value.URL, CanAsk: value.CanAsk}
		for _, role := range value.Roles {
			out := p.CatalogRole{ID: p.ID(role.ID), Name: role.Name, DisplayName: role.DisplayName,
				Description: role.Description, State: role.State, Request: p.ID(role.Request), EndsOn: day(role.EndsOn), TimeLimit: application.LimitLabel(role.TimeLimit),
				Durations: []p.Duration{}, Duration: role.Duration}
			for _, d := range role.Durations {
				out.Durations = append(out.Durations, p.Duration{Code: d, Label: application.DurationLabel(d), Ends: day(application.DurationEnd(d, application.Today()))})
			}
			if role.Through != nil {
				out.Through, out.ThroughEndsOn = role.Through.DisplayName, day(role.Through.EndsOn)
			}
			service.Roles = append(service.Roles, out)
		}
		out = append(out, service)
	}
	return out, nil
}

func (c catalog) PersonAccess(ctx context.Context, userID string) ([]p.Holding, error) {
	values, err := c.management.PersonAccess(ctx, userID)
	if err != nil {
		return nil, catalogError(err)
	}
	out := make([]p.Holding, 0, len(values))
	for _, v := range values {
		out = append(out, p.Holding{Kind: v.Kind, ID: p.ID(v.ID), Name: v.Name, DisplayName: v.DisplayName, EndsOn: day(v.EndsOn)})
	}
	return out, nil
}

func (c catalog) RequestServiceRole(ctx context.Context, userID, serviceID, roleID, duration, reason string) error {
	_, err := c.management.RequestServiceRole(ctx, userID, serviceID, roleID, duration, reason)
	return catalogError(err)
}

// day is a last day as My account shows it, or "" for none.
func day(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format(time.DateOnly)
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
	case application.IsKind(err, application.KindRateLimited):
		return &accounts.Error{Code: "rate_limited"}
	case application.IsKind(err, application.KindConflict), application.IsKind(err, application.KindValidation),
		application.IsKind(err, application.KindForbidden):
		return &accounts.Error{Code: "state_changed"}
	}
	return err
}

func (c catalog) RequestNav(ctx context.Context, userID string) (p.RequestNav, error) {
	mine, waiting, approver, err := c.management.RequestsWaitingFor(ctx, userID)
	return p.RequestNav{Mine: mine, Waiting: waiting, Approver: approver}, catalogError(err)
}

// PersonRequestList lists requests for the person's own access in the
// pending and decided views, and the requests they decide in waiting and
// byme.
func (c catalog) PersonRequestList(ctx context.Context, userID string, query p.RequestQuery, limit int) (p.RequestList, error) {
	f := application.RequestFilter{View: query.View, Query: query.Query, Offset: query.Offset, Limit: limit}
	if query.View == "pending" || query.View == "decided" {
		f.SubjectID = userID
	}
	rows, counts, err := c.management.ListRequests(ctx, userID, f)
	if err != nil {
		return p.RequestList{}, catalogError(err)
	}
	out := p.RequestList{Requests: make([]p.RequestSummary, 0, len(rows)), Matched: counts.Matched, Waiting: counts.Waiting, ByMe: counts.ByMe}
	out.Total = map[string]int{"pending": counts.Pending, "decided": counts.Decided, "waiting": counts.Waiting, "byme": counts.ByMe}[query.View]
	for _, row := range rows {
		out.Requests = append(out.Requests, summary(row, userID))
	}
	return out, nil
}

// summary is a request as My account lists it. While it waits it shows what
// it gives now, and once approved what it gave; otherwise what was asked.
func summary(r application.RequestRow, userID string) p.RequestSummary {
	howLong := r.Duration
	if r.Status == "pending" || r.Status == "approved" {
		howLong = r.Gives
	}
	return p.RequestSummary{ID: p.ID(r.ID), Target: r.TargetDisplayName, TargetName: r.Target.Name, Kind: r.Target.Type,
		Service: r.ServiceDisplayName, ServiceGone: r.Service != "" && !r.ServiceOffers && r.Status == "pending",
		Subject: r.SubjectName, SubjectUsername: r.SubjectUsername, ForMe: r.SubjectID() == userID,
		Requester: r.RequesterName, RequesterUsername: r.RequesterUsername, ByMe: r.RequesterID() == userID,
		Keep: r.KeepLonger, HowLong: application.DurationLabel(howLong), Status: r.Status,
		Approvals: r.Approvals, ApprovalsRequired: r.ApprovalsRequired,
		CreatedAt: p.Time(r.CreatedAt.UTC().Format(time.RFC3339)), EndsOn: day(r.EndsOn)}
}

func (c catalog) PersonRequest(ctx context.Context, userID, requestID string) (p.RequestDetail, error) {
	v, err := c.management.RequestView(ctx, userID, requestID)
	if err != nil {
		return p.RequestDetail{}, catalogError(err)
	}
	r := v.Request
	out := p.RequestDetail{Request: summary(r, userID), Reason: r.Reason, Asked: application.DurationLabel(r.Duration),
		Gives: r.Gives, GivesLabel: application.DurationLabel(r.Gives), GivesEnds: day(application.DurationEnd(r.Gives, application.Today())),
		TimeLimit: application.LimitLabel(r.TimeLimit), CanDecide: v.CanDecide, CanWithdraw: v.CanWithdraw, DecidedByMe: v.Decided,
		NeedsPassword: v.Rights && v.CanDecide, RequesterEmailed: v.RequesterEmailed,
		Decisions: []p.RequestVerdict{}, Brings: []p.BroughtGroup{}, Earlier: []p.RequestSummary{}, History: []p.RequestEvent{}, Choices: []p.Duration{}}
	if r.KeepLonger {
		out.HasUntil = day(r.HasUntil)
	}
	for _, d := range v.Decisions {
		out.Decisions = append(out.Decisions, p.RequestVerdict{Approver: d.ApproverName, ApproverUsername: d.ApproverUsername, Decision: d.Decision,
			Reason: d.Reason, HowLong: application.DurationLabel(d.Duration), At: p.Time(d.CreatedAt.UTC().Format(time.RFC3339))})
	}
	for _, g := range v.Brings {
		out.Brings = append(out.Brings, p.BroughtGroup{Name: g.Name, DisplayName: g.DisplayName, Has: g.Has, Until: day(g.Until)})
	}
	for _, e := range v.Earlier {
		out.Earlier = append(out.Earlier, summary(e, userID))
	}
	for _, e := range v.History {
		by := "Grant"
		if e.Actor != nil {
			by = e.Actor.DisplayName
		}
		out.History = append(out.History, p.RequestEvent{At: p.Time(e.OccurredAt.UTC().Format(time.RFC3339)), Text: application.RequestStep(e), By: by})
	}
	if v.CanDecide {
		limit := r.Gives
		if limit == "none" {
			limit = ""
		}
		choices, _ := application.DurationChoices(limit, nil)
		for _, d := range choices {
			out.Choices = append(out.Choices, p.Duration{Code: d, Label: application.DurationLabel(d), Ends: day(application.DurationEnd(d, application.Today()))})
		}
	}
	return out, nil
}

// DecideRequest records the person's decision, then finds the next request
// that waits for them.
func (c catalog) DecideRequest(ctx context.Context, userID, requestID string, decision p.RequestDecision) (p.DecisionOutcome, error) {
	_, _, err := c.management.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: requestID, ApproverUserID: userID,
		Decision: decision.Decision, Reason: decision.Reason, Duration: decision.Duration})
	if err != nil {
		return p.DecisionOutcome{}, catalogError(err)
	}
	// The decision is made; what follows only shapes the next page.
	out := p.DecisionOutcome{Message: "Decided."}
	if row, err := c.management.GetRequestRow(ctx, requestID); err == nil {
		out.Request = summary(row, userID)
		told, _ := c.management.RequesterTold(ctx, row.RequesterID())
		ends := ""
		if row.EndsOn != nil {
			ends = row.EndsOn.Format("2 Jan 2006")
		}
		out.Message = application.DecidedNotice{Status: row.Status, Subject: row.SubjectName, Target: row.TargetDisplayName,
			Requester: row.RequesterName, EndsOn: ends, Keep: row.KeepLonger, Told: told,
			StillNeeds: row.ApprovalsRequired - row.Approvals}.String()
	}
	if next, _, err := c.management.ListRequests(ctx, userID, application.RequestFilter{View: "waiting", Limit: 1}); err == nil && len(next) == 1 {
		out.Next = p.ID(next[0].ID)
	}
	return out, nil
}
