package application

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"grant/internal/change"
)

var historyCursor = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type HistoryActor struct {
	UID         string `json:"uid"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type HistoryEntity struct {
	Type        string `json:"type"`
	UID         string `json:"uid"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Involvement string `json:"involvement"`
}

// HistoryCredential identifies how the actor authenticated. For an API token,
// IssuedBy names the person who created it; when that differs from the actor,
// someone else's token was used.
type HistoryCredential struct {
	Type     string        `json:"type"`
	UID      string        `json:"uid,omitempty"`
	Name     string        `json:"name,omitempty"`
	IssuedBy *HistoryActor `json:"issued_by,omitempty"`
}

type HistoryEvent struct {
	UID        string             `json:"uid"`
	EventType  string             `json:"event_type"`
	OccurredAt time.Time          `json:"occurred_at"`
	Source     string             `json:"source"`
	Outcome    string             `json:"outcome"`
	Actor      *HistoryActor      `json:"actor"`
	Credential *HistoryCredential `json:"credential"`
	Summary    string             `json:"summary"`
	Entities   []HistoryEntity    `json:"entities"`
	Details    map[string]string  `json:"details"`
}

// historyEventColumns expands the selected events with their actor, the
// credential that authenticated it, and every indexed entity.
const historyEventColumns = `
	SELECT selected.id::text,selected.event_type,selected.occurred_at,selected.source,selected.payload,
		COALESCE(actor.id::text,''),COALESCE(actor.username,''),COALESCE(actor.display_name,''),
		COALESCE(selected.credential_type,''),COALESCE(selected.credential_id::text,''),COALESCE(token.name,''),
		COALESCE(issuer.id::text,''),COALESCE(issuer.username,''),COALESCE(issuer.display_name,''),
		COALESCE(entity.entity_type,''),COALESCE(entity.entity_id::text,''),
		COALESCE(entity.canonical_name,''),COALESCE(entity.display_name,''),COALESCE(entity.involvement,'')
	FROM selected
	LEFT JOIN users actor ON actor.id=selected.actor_user_id
	LEFT JOIN api_tokens token ON selected.credential_type='api_token' AND token.id=selected.credential_id
	LEFT JOIN users issuer ON issuer.id=token.issued_by_user_id
	LEFT JOIN audit_event_entities entity ON entity.audit_event_id=selected.id
	ORDER BY selected.id DESC,entity.entity_type,entity.canonical_name`

func (s *Service) ListEntityHistoryPage(ctx context.Context, entityType, entityID string, page Page) (PageResult[HistoryEvent], error) {
	if !validHistoryEntityType(entityType) {
		return PageResult[HistoryEvent]{}, &AppError{Kind: KindValidation, Field: "entity_type", Message: "unsupported history entity type"}
	}
	if !historyCursor.MatchString(entityID) {
		return PageResult[HistoryEvent]{}, &AppError{Kind: KindValidation, Field: "entity", Message: "entity identifier is invalid"}
	}
	if err := validateHistoryPage(page); err != nil {
		return PageResult[HistoryEvent]{}, err
	}
	if err := s.authorizeHistory(ctx, entityType, entityID); err != nil {
		return PageResult[HistoryEvent]{}, err
	}
	query := `WITH selected AS (
		SELECT event.id,event.event_type,event.occurred_at,event.source,event.actor_user_id,event.payload,
			event.credential_type,event.credential_id
		FROM audit_event_entities focus
		JOIN audit_events event ON event.id=focus.audit_event_id
		WHERE focus.entity_type=$1 AND focus.entity_id=$2
		  AND ($3='' OR event.id<NULLIF($3,'')::uuid)
		ORDER BY event.id DESC LIMIT $4
	)
` + historyEventColumns
	rows, err := s.pool.Query(ctx, query, entityType, entityID, page.After, page.Limit+1)
	if err != nil {
		return PageResult[HistoryEvent]{}, databaseError(err, "history")
	}
	defer rows.Close()
	result, err := collectHistoryRows(rows, page.Limit)
	if err != nil || entityType != "user" {
		return result, err
	}
	// A person's email address and Linux account details are for those who
	// manage people.
	if change.Actor(ctx) != "" {
		if err := authorizeObject(ctx, s.pool, ActionManageUsers, "user", entityID); IsKind(err, KindForbidden) {
			withholdPrivate(result.Values)
		} else if err != nil {
			return result, err
		}
	}
	return result, nil
}

// withholdPrivate takes the values of private fields out of history events,
// which then say only that they changed.
func withholdPrivate(events []HistoryEvent) {
	for i := range events {
		withheld := false
		for _, field := range privateFields {
			if _, ok := events[i].Details[field]; ok {
				delete(events[i].Details, field)
				delete(events[i].Details, "previous_"+field)
				withheld = true
			}
		}
		if withheld {
			events[i].Summary = describeHistoryEvent(events[i])
		}
	}
}

// authorizeHistory lets anyone who may act on an object read its history. A request's history is also open to the people who may
// see the request.
func (s *Service) authorizeHistory(ctx context.Context, entityType, entityID string) error {
	if entityType == "access_request" {
		if actor := change.Actor(ctx); actor != "" {
			if visible, err := s.CanViewAccessRequest(ctx, entityID, actor); err != nil || visible {
				return err
			}
		}
		return authorize(ctx, s.pool, ActionAdministerSystem, RootScope())
	}
	scope, err := scopeOf(ctx, s.pool, entityType, entityID)
	if err != nil {
		return err
	}
	return authorizeAny(ctx, s.pool, scope)
}

// ListAuditHistoryPage is the whole audit log, for system administrators.
func (s *Service) ListAuditHistoryPage(ctx context.Context, page Page) (PageResult[HistoryEvent], error) {
	if err := validateHistoryPage(page); err != nil {
		return PageResult[HistoryEvent]{}, err
	}
	if err := authorize(ctx, s.pool, ActionAdministerSystem, RootScope()); err != nil {
		return PageResult[HistoryEvent]{}, err
	}
	query := `WITH selected AS (
		SELECT event.id,event.event_type,event.occurred_at,event.source,event.actor_user_id,event.payload,
			event.credential_type,event.credential_id
		FROM audit_events event
		WHERE ($1='' OR event.id<NULLIF($1,'')::uuid)
		ORDER BY event.id DESC LIMIT $2
	)
` + historyEventColumns
	rows, err := s.pool.Query(ctx, query, page.After, page.Limit+1)
	if err != nil {
		return PageResult[HistoryEvent]{}, databaseError(err, "history")
	}
	defer rows.Close()
	return collectHistoryRows(rows, page.Limit)
}

type historyRows interface {
	Next() bool
	Scan(...any) error
	Err() error
}

func collectHistoryRows(rows historyRows, limit int) (PageResult[HistoryEvent], error) {
	result := PageResult[HistoryEvent]{Values: []HistoryEvent{}}
	for rows.Next() {
		var eventID, eventType, source string
		var occurredAt time.Time
		var payload []byte
		var actor, issuer HistoryActor
		var credential HistoryCredential
		var entity HistoryEntity
		if err := rows.Scan(&eventID, &eventType, &occurredAt, &source, &payload,
			&actor.UID, &actor.Username, &actor.DisplayName,
			&credential.Type, &credential.UID, &credential.Name,
			&issuer.UID, &issuer.Username, &issuer.DisplayName,
			&entity.Type, &entity.UID, &entity.Name, &entity.DisplayName, &entity.Involvement); err != nil {
			return result, err
		}
		if len(result.Values) == 0 || result.Values[len(result.Values)-1].UID != eventID {
			details := map[string]string{}
			if err := json.Unmarshal(payload, &details); err != nil {
				return result, fmt.Errorf("decode audit details: %w", err)
			}
			event := HistoryEvent{
				UID: eventID, EventType: eventType, OccurredAt: occurredAt, Source: source,
				Outcome: historyOutcome(eventType), Details: details, Entities: []HistoryEntity{},
			}
			if actor.UID != "" {
				event.Actor = &HistoryActor{UID: actor.UID, Username: actor.Username, DisplayName: actor.DisplayName}
			}
			if credential.Type != "" {
				if issuer.UID != "" {
					credential.IssuedBy = &issuer
				}
				event.Credential = &credential
			}
			result.Values = append(result.Values, event)
		}
		if entity.UID != "" {
			index := len(result.Values) - 1
			result.Values[index].Entities = append(result.Values[index].Entities, entity)
		}
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if len(result.Values) > limit {
		result.Values = result.Values[:limit]
		result.HasMore = true
	}
	for index := range result.Values {
		result.Values[index].Summary = describeHistoryEvent(result.Values[index])
	}
	return result, nil
}

func validateHistoryPage(page Page) error {
	if page.Limit < 1 || page.Limit > 200 {
		return &AppError{Kind: KindValidation, Field: "page_size", Message: "history page size must be from 1 through 200"}
	}
	if page.After != "" && !historyCursor.MatchString(page.After) {
		return &AppError{Kind: KindValidation, Field: "page_token", Message: "history page token is invalid"}
	}
	return nil
}

func validHistoryEntityType(value string) bool {
	switch value {
	case "user", "group", "role", "delegation", "access_request", "domain", "service":
		return true
	default:
		return false
	}
}

func historyOutcome(eventType string) string {
	if strings.HasSuffix(eventType, "_login.failed") || eventType == "access_request.rejected" || eventType == "oidc_identity.mismatch" {
		return "denied"
	}
	return "succeeded"
}

// selfGivenText marks access a root owner gave themself.
func selfGivenText(event HistoryEvent) string {
	if event.Details["self_given"] == "true" {
		return ", given to themself"
	}
	return ""
}

// fieldLabels name the fields an update records (noteChange).
var fieldLabels = map[string]string{"display_name": "name", "surname": "surname", "email": "email address",
	"home_directory": "home directory", "login_shell": "login shell", "description": "description", "url": "address",
	"requestable": "requests", "approvals_required": "approvals", "direct_add": "direct adds"}

// privateFields are what a person's history shows only to those who manage
// people, as their page does (N10).
var privateFields = []string{"email", "home_directory", "login_shell"}

// changesText describes an update's changes, such as ": login shell
// /bin/bash → /bin/zsh; approvals 2 → 1", or "" for none. A private field
// withheld from the reader says only that it changed.
func changesText(details map[string]string) string {
	var parts []string
	for _, field := range strings.Split(details["changed"], ",") {
		label, known := fieldLabels[field]
		if !known {
			continue
		}
		after, shown := details[field]
		before := details["previous_"+field]
		switch {
		case !shown || field == "description":
			parts = append(parts, label+" changed")
		case after == "true" || after == "false":
			parts = append(parts, label+map[string]string{"true": " on", "false": " off"}[after])
		case field == "display_name" || field == "surname":
			parts = append(parts, label+" “"+before+"” → “"+after+"”")
		case before == "":
			parts = append(parts, label+" set to "+after)
		case after == "":
			parts = append(parts, label+" "+before+" removed")
		default:
			parts = append(parts, label+" "+before+" → "+after)
		}
	}
	if from, to := details["moved_from"], details["moved_to"]; from != "" || to != "" {
		parts = append(parts, "moved from "+from+" to "+to)
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + strings.Join(parts, "; ")
}

func describeHistoryEvent(event HistoryEvent) string {
	name := func(involvement string) string {
		for _, entity := range event.Entities {
			for _, part := range strings.Split(entity.Involvement, ",") {
				if part == involvement {
					return entity.Name
				}
			}
		}
		return "unknown"
	}
	resource := func() string {
		for _, entity := range event.Entities {
			if entity.Involvement == "resource" {
				return entity.Name
			}
		}
		return "resource"
	}
	switch event.EventType {
	case "user.created", "group.created", "role.created":
		return "Created " + resource() + "."
	case "user.updated", "group.updated", "role.updated":
		return "Updated " + resource() + changesText(event.Details) + "."
	case "user.active", "group.active", "role.active":
		return "Activated " + resource() + "."
	case "user.disabled", "group.disabled", "role.disabled":
		return "Disabled " + resource() + "."
	case "user.retired", "group.retired", "role.retired":
		return "Retired " + resource() + "."
	case "user.restored", "group.restored", "role.restored":
		return "Restored " + resource() + "."
	case "membership.added":
		return "Added " + name("member") + " to " + name("group") + untilText(event) + selfGivenText(event) + "."
	case "membership.removed":
		return "Removed " + name("member") + " from " + name("group") + "."
	case "membership.expired":
		return "Ended " + name("group") + " for " + name("member") + "; it ran until " + event.Details["ends_on"] + "."
	case "membership.end_changed":
		return endSummary(event, name("group"), name("member"))
	case "role_assignment.added":
		return "Assigned " + name("role") + " to " + name("assignee") + untilText(event) + selfGivenText(event) + "."
	case "role_assignment.removed":
		return "Removed " + name("role") + " from " + name("assignee") + "."
	case "role_assignment.expired":
		return "Ended " + name("role") + " for " + name("assignee") + "; it ran until " + event.Details["ends_on"] + "."
	case "role_assignment.end_changed":
		return endSummary(event, name("role"), name("assignee"))
	case "access_reminder.queued":
		target := name("group")
		if event.Details["role_id"] != "" {
			target = name("role")
		}
		return "Queued a reminder email for " + name("member") + ": " + target + " until " + event.Details["ends_on"] + "."
	case "time_limit.changed":
		target := name("group")
		if event.Details["role_id"] != "" {
			target = name("role")
		}
		switch previous, next := event.Details["previous"], event.Details["time_limit"]; {
		case next == "":
			return "Removed the time limit of " + target + "."
		case previous == "":
			return "Set the time limit of " + target + " to " + LimitLabel(next) + "."
		default:
			return "Changed the time limit of " + target + " from " + limitPhrase(previous) + " to " + limitPhrase(next) + "."
		}
	case "group_grant.added":
		return "Added grant: members of " + name("source") + " also receive " + name("granted") + "."
	case "group_grant.removed":
		return "Removed grant: members of " + name("source") + " no longer receive " + name("granted") + "."
	case "role_group_grant.added":
		return "Added grant: users assigned " + name("source") + " also receive " + name("granted") + "."
	case "role_group_grant.removed":
		return "Removed grant: users assigned " + name("source") + " no longer receive " + name("granted") + "."
	case "domain.created":
		return "Created domain " + name("domain") + "."
	case "domain.updated":
		return "Changed domain " + name("domain") + changesText(event.Details) + "."
	case "domain.retired":
		return "Retired domain " + name("domain") + "."
	case "domain.restored":
		return "Restored domain " + name("domain") + "."
	case "domain_owner.added":
		return "Made " + name("owner") + " an owner of " + name("domain") + "."
	case "domain_owner.removed":
		return name("owner") + " is no longer an owner of " + name("domain") + "."
	case "delegation.created":
		return "Delegated to " + name("role") + " in " + name("domain") + "."
	case "delegation.ended":
		return "Ended a delegation to " + name("role") + " in " + name("domain") + "."
	case "access_request.created":
		d := event.Details["duration"]
		switch {
		case event.Details["keep_longer"] == "true":
			return "Asked to keep " + name("target") + " longer for " + name("subject") + ", " + durationPhrase(d) + " from approval."
		case d != "":
			return "Requested " + name("target") + " for " + name("subject") + " " + durationPhrase(d) + "."
		}
		return "Requested " + name("target") + " for " + name("subject") + "."
	case "approval_decision.recorded":
		switch event.Details["decision"] {
		case "reject":
			if reason := event.Details["reason"]; reason != "" {
				return "Rejected " + name("target") + " for " + name("subject") + ": " + reason
			}
			return "Rejected " + name("target") + " for " + name("subject") + "."
		case "approve":
			if d := event.Details["duration"]; d != "" {
				text := "Approved " + name("target") + " for " + name("subject") + " " + durationPhrase(d)
				if asked := event.Details["asked"]; asked != "" && asked != d {
					text += "; asked " + durationPhrase(asked)
				}
				return text + "."
			}
			return "Approved " + name("target") + " for " + name("subject") + "."
		}
		return "Approval decision for access request " + name("request") + "."
	case "access_request.approved":
		if _, ok := event.Details["ends_on"]; ok {
			return "Request approved: " + name("subject") + " has " + name("target") + untilOrNoEnd(event) + "."
		}
		return "Approved access request " + name("request") + "."
	case "access_request.rejected":
		return "Rejected access request " + name("request") + "."
	case "access_request.cancelled":
		switch event.Details["reason"] {
		case "withdrawn":
			return "Withdrew the request for " + name("subject") + " to receive " + name("target") + "."
		case "subject_unavailable":
			return "Cancelled the request for " + name("subject") + " to receive " + name("target") + ": the user is no longer active."
		case "target_unavailable":
			return "Cancelled the request for " + name("subject") + " to receive " + name("target") + ": it is no longer active or takes no requests."
		}
		return "Cancelled access request " + name("request") + "."
	case "api_token.issued":
		return "Issued an API token for " + name("user") + "."
	case "api_token.comment_changed":
		return "Changed the comment on an API token of " + name("user") + "."
	case "api_token.revoked":
		return "Revoked the API token of " + name("user") + "."
	case "directory_password.set":
		return "Set the LDAP password for " + name("user") + "."
	case "service_password.changed":
		return "Made a new password for " + name("user") + "; LDAP gets it at the next sync."
	case "service_password.shown":
		return "Showed the password of " + name("user") + "."
	case "service_password.written":
		return "LDAP got the password of " + name("user") + "."
	case "oidc_identity.linked":
		return "Linked single sign-on for " + name("user") + "."
	case "oidc_identity.unlinked":
		return "Unlinked single sign-on for " + name("user") + "."
	case "user.pseudonymised":
		return "Replaced the names of retired person " + name("user") + " with a pseudonym."
	case "oidc_identity.link_allowed":
		return "Allowed single sign-on to link to " + name("user") + " within the hour."
	case "oidc_identity.link_withdrawn":
		return "Withdrew the allowance for single sign-on to link to " + name("user") + "."
	case "oidc_identity.mismatch":
		return "Refused single sign-on for " + name("user") + " because the provider identity did not match."
	case "directory.imported":
		return "Imported " + event.Details["users"] + " users and " + event.Details["groups"] + " groups from LDAP."
	case "web_session.created":
		return "Created a browser session for " + name("user") + "."
	case "web_session.revoked":
		return "Revoked a browser session for " + name("user") + "."
	case "web_session.confirmed":
		return name("user") + " confirmed it's them."
	case "account_session.created":
		return "Signed in to selfservice for " + name("user") + "."
	case "account_session.revoked":
		return "Signed out of selfservice for " + name("user") + "."
	case "account_session.rotated":
		return "Renewed the account session for " + name("user") + "."
	case "account_profile.updated":
		return "Saved the own-account profile for " + name("user") + "."
	case "account_login.failed":
		return "Refused an account sign-in."
	case "sign_in.unlocked":
		return "Unlocked the sign-in of " + name("user") + "."
	case "sign_in.sessions_ended":
		if event.Details["sessions"] == "1" {
			return "Signed " + name("user") + " out everywhere; 1 session ended."
		}
		return "Signed " + name("user") + " out everywhere; " + event.Details["sessions"] + " sessions ended."
	case "account_portal.disabled":
		return "Disabled selfservice and revoked its browser sessions."
	case "account_email.previous_address_confirmed":
		return "The previous address approved the email change for " + name("user") + "."
	case "account_email.new_mailbox_confirmed":
		return "The new address approved the email change for " + name("user") + "."
	case "account_email.verified":
		return name("user") + " verified their email address."
	case "account_email.verification_cancelled":
		return name("user") + " cancelled the verification of their email address."
	case "account_email.change_requested":
		return name("user") + " asked to change their email address."
	case "account_email.change_resent":
		return name("user") + " asked for the email change links again."
	case "account_email.change_cancelled":
		return name("user") + " cancelled their email change."
	case "account_email.change_activated":
		return "The email change for " + name("user") + " took effect."
	case "account_enrollment.mailbox_proved":
		return name("user") + " opened their link to set a password."
	case "account_enrollment.ended", "account_recovery.ended":
		link := "The link to set a password for " + name("user")
		if event.EventType == "account_recovery.ended" {
			link = "The Forgot password link for " + name("user")
		}
		switch event.Details["state"] {
		case "completed":
			return link + " was used; it doesn't work again."
		case "expired":
			return link + " expired."
		case "cancelled":
			return link + " was cancelled."
		case "invalidated":
			return link + " stopped working: their account changed."
		}
		return link + " stopped working."
	case "account_recovery.issued":
		return "Forgot password sent " + name("user") + " a link to choose a new password."
	case "account_recovery.mailbox_proved":
		return name("user") + " opened their Forgot password link."
	case "person_password.claimed":
		switch event.Details["source"] {
		case "enrollment":
			return name("user") + " chose a password from their link; writing it to LDAP."
		case "recovery":
			return name("user") + " chose a new password from Forgot password; writing it to LDAP."
		}
		return name("user") + " changed their password; writing it to LDAP."
	case "person_password.succeeded":
		return "LDAP took the new password of " + name("user") + "."
	case "person_password.rejected":
		return "LDAP refused the new password of " + name("user") + "; the old one still works."
	case "person_password.not_sent":
		return "Didn't send the new password of " + name("user") + " to LDAP; the old one still works."
	case "person_password.uncertain", "person_password.quarantined":
		return "Couldn't tell whether LDAP took the new password of " + name("user") + "."
	case "person_password.resolved":
		return "Settled whether LDAP took the new password of " + name("user") + "."
	case "person_password.unconfirmed":
		return "LDAP never answered about the new password of " + name("user") + "; it may not have taken."
	case "builtin_login.failed":
		return "Refused a sign-in on the recovery page."
	case "ldap_login.failed":
		return "Refused a sign-in with an LDAP password."
	case "oidc_login.failed":
		return "Refused a sign-in through single sign-on."
	case "bootstrap.confirmed":
		return "Confirmed the break-glass administrator."
	case "service.created":
		return "Created service " + name("service") + "."
	case "service.updated":
		return "Changed service " + name("service") + changesText(event.Details) + "."
	case "service.disabled":
		return "Disabled service " + name("service") + "; My account no longer shows it."
	case "service.enabled":
		return "Enabled service " + name("service") + "; My account shows it."
	case "service.role_added":
		return "Service " + name("service") + " now offers " + name("role") + "."
	case "service.role_removed":
		return "Service " + name("service") + " no longer offers " + name("role") + "."
	case "service.audience_added", "service.audience_removed":
		if event.Details["audience"] == "" {
			return "Let everyone ask for " + name("service") + "."
		}
		return "Limited who may ask for " + name("service") + " to members of " + andList(strings.Split(event.Details["audience"], ",")) + "."
	case "group_password_reset.changed":
		if event.Details["self_service_password_reset"] == "off" {
			return "Turned self-service password reset off for the members of " + name("group") + "."
		}
		return "Allowed self-service password reset again for the members of " + name("group") + "."
	case "account_reset_link.made":
		notice := " Nobody was told by email: the address isn't confirmed."
		if event.Details["notice"] == "queued" {
			notice = " Their confirmed address gets a notice without the link."
		}
		return "Made a password reset link for " + name("user") + " to hand over; it was shown once and never emailed." + notice
	case "account_reset_link.opened":
		return name("user") + " opened the reset link an administrator made."
	case "account_recovery.refused":
		groups := ""
		if event.Details["groups"] != "" {
			groups = " (" + strings.ReplaceAll(event.Details["groups"], ",", ", ") + ")"
		}
		return "Forgot password sent " + name("user") + " a notice instead of a link: self-service password reset is off for them" + groups + "."
	case "account_enrollment.invited":
		if event.Details["reason"] == "administrator" {
			return "Sent " + name("user") + " a link to set a new password."
		}
		return "Sent " + name("user") + " a link to set their first password."
	case "account_email.verification_requested":
		if event.Details["by"] == "administrator" {
			return "Sent " + name("user") + " a link to verify their email address."
		}
		return name("user") + " asked for a link to verify their email address."
	case "person_password_policy.changed":
		return "Changed the password rules."
	case "person_password_policy.applied":
		return "LDAP took the password rules."
	case "person_password_policy.failed":
		return "Couldn't write the password rules to LDAP."
	case "sign_in.changed":
		return "Changed how people sign in, to " + signInLabel(event.Details["method"]) + "."
	case "ldap_sync.started":
		return "Started the directory sync."
	case "ldap_sync.stopped":
		return "Stopped the directory sync: the directory, or the attributes Grant names entries by, changed since it started."
	case "ldap_sync.resumed":
		return "Resumed the directory sync in the directory it started in."
	case "ldap_sync.behind":
		return "Stopped the directory sync: the directory has changes the database doesn't, as after restoring an older backup."
	case "ldap_sync.takeover_confirmed":
		if event.Details["behind"] == "true" {
			return "Agreed that the directory sync goes on from the database: it deletes the " + event.Details["users"] + " users and " +
				event.Details["groups"] + " groups the database doesn't know, and undoes the directory's later changes."
		}
		return "Agreed that the directory sync deletes the " + event.Details["users"] + " users and " + event.Details["groups"] + " groups Grant doesn't know, and starts."
	default:
		return strings.ReplaceAll(event.EventType, "_", " ") + "."
	}
}

// signInLabel names a sign-in method for history.
func signInLabel(method string) string {
	switch method {
	case SignInLDAP:
		return "LDAP passwords"
	case SignInOIDC:
		return "single sign-on"
	}
	return method
}

// andList joins names as "a", "a and b" or "a, b and c".
func andList(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
