package change

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

type auditEntityRef struct {
	typeName    string
	id          string
	involvement string
}

func recordAuditEventEntities(ctx context.Context, tx pgx.Tx, eventID string, event Event) error {
	refs, err := auditEntityRefs(ctx, tx, event)
	if err != nil {
		return err
	}
	refs = mergeAuditEntityRefs(refs)
	for _, ref := range refs {
		name, displayName, err := auditEntitySnapshot(ctx, tx, ref)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_event_entities(
			audit_event_id,entity_type,entity_id,involvement,canonical_name,display_name)
			VALUES($1,$2,$3,$4,$5,$6)`, eventID, ref.typeName, ref.id, ref.involvement, name, displayName); err != nil {
			return fmt.Errorf("index audit event entity: %w", err)
		}
	}
	return nil
}

func auditEntityRefs(ctx context.Context, tx pgx.Tx, event Event) ([]auditEntityRef, error) {
	switch value := event.(type) {
	case ResourceEvent:
		return []auditEntityRef{{string(value.Resource), value.ResourceID, "resource"}}, nil
	case RelationshipEvent:
		refs := relationshipEntityRefs(value)
		requestID, err := relationshipAccessRequest(ctx, tx, value)
		if err != nil {
			return nil, err
		}
		if requestID != "" {
			requestRefs, err := accessRequestEntityRefs(ctx, tx, requestID)
			if err != nil {
				return nil, err
			}
			refs = append(refs, requestRefs...)
		}
		return refs, nil
	case GenericEvent:
		return genericEntityRefs(ctx, tx, value)
	default:
		return nil, fmt.Errorf("unsupported audit event type %T", event)
	}
}

func relationshipEntityRefs(event RelationshipEvent) []auditEntityRef {
	switch event.Relationship {
	case Membership:
		return []auditEntityRef{{"user", event.LeftID, "member"}, {"group", event.RightID, "group"}}
	case RoleAssignment:
		return []auditEntityRef{{"user", event.LeftID, "assignee"}, {"role", event.RightID, "role"}}
	case GroupGrant:
		return []auditEntityRef{{"group", event.LeftID, "source"}, {"group", event.RightID, "granted"}}
	case RoleGroupGrant:
		return []auditEntityRef{{"role", event.LeftID, "source"}, {"group", event.RightID, "granted"}}
	default:
		return nil
	}
}

func genericEntityRefs(ctx context.Context, tx pgx.Tx, event GenericEvent) ([]auditEntityRef, error) {
	switch event.Kind() {
	case "domain.created", "domain.retired", "domain.restored":
		return []auditEntityRef{{"domain", event.Data["domain_id"], "domain"}}, nil
	case "domain_owner.added", "domain_owner.removed":
		return []auditEntityRef{{"domain", event.Data["domain_id"], "domain"}, {"user", event.Data["user_id"], "owner"}}, nil
	case "delegation.created", "delegation.ended":
		return []auditEntityRef{{"delegation", event.Data["delegation_id"], "delegation"},
			{"role", event.Data["role_id"], "role"}, {"domain", event.Data["domain_id"], "domain"}}, nil
	case "bootstrap.confirmed":
		return []auditEntityRef{{"user", event.Data["user_id"], "user"}}, nil
	case "service.created", "service.updated", "service.disabled", "service.enabled":
		return []auditEntityRef{{"service", event.Data["service_id"], "service"}}, nil
	case "service.role_added", "service.role_removed":
		return []auditEntityRef{{"service", event.Data["service_id"], "service"}, {"role", event.Data["role_id"], "role"}}, nil
	case "api_token.issued", "api_token.comment_changed", "api_token.revoked", "directory_password.set", "web_session.created", "web_session.revoked",
		"account_session.created", "account_session.revoked", "account_session.rotated", "account_profile.updated",
		"account_email.verification_requested", "account_email.verified", "account_email.verification_cancelled",
		"account_email.change_requested", "account_email.change_resent", "account_email.change_cancelled",
		"account_email.new_mailbox_confirmed", "account_email.previous_address_confirmed", "account_email.change_activated",
		"oidc_identity.linked", "oidc_identity.unlinked", "oidc_identity.mismatch",
		"service_password.changed", "service_password.shown", "service_password.written":
		if event.Data["user_id"] == "" {
			return nil, nil
		}
		return []auditEntityRef{{"user", event.Data["user_id"], "user"}}, nil
	case "person_password.claimed", "person_password.succeeded", "person_password.rejected",
		"person_password.not_sent", "person_password.uncertain", "person_password.quarantined", "person_password.resolved",
		"account_enrollment.invited":
		return []auditEntityRef{{"user", event.Data["user_id"], "user"}}, nil
	case "access_request.created", "approval_decision.recorded", "access_request.approved", "access_request.rejected", "access_request.cancelled":
		return accessRequestEntityRefs(ctx, tx, event.Data["access_request_id"])
	case "group_password_reset.changed":
		return []auditEntityRef{{"group", event.Data["group_id"], "group"}}, nil
	case "account_recovery.refused", "account_reset_link.made", "account_reset_link.opened":
		return []auditEntityRef{{"user", event.Data["user_id"], "user"}}, nil
	default:
		return nil, nil
	}
}

// relationshipAccessRequest returns the request whose approval created the
// relationship, if any.
func relationshipAccessRequest(ctx context.Context, tx pgx.Tx, event RelationshipEvent) (string, error) {
	tables := map[RelationshipType]string{
		Membership: "user_group_memberships", RoleAssignment: "user_role_assignments",
		GroupGrant: "group_grants", RoleGroupGrant: "role_group_grants",
	}
	table, ok := tables[event.Relationship]
	if !ok {
		return "", fmt.Errorf("unsupported relationship type %q", event.Relationship)
	}
	var requestID string
	err := tx.QueryRow(ctx, `SELECT COALESCE(access_request_id::text,'') FROM `+table+` WHERE id=$1`, event.RelationshipID).Scan(&requestID)
	if err != nil {
		return "", fmt.Errorf("resolve relationship access request: %w", err)
	}
	return requestID, nil
}

func accessRequestEntityRefs(ctx context.Context, tx pgx.Tx, requestID string) ([]auditEntityRef, error) {
	if requestID == "" {
		return nil, nil
	}
	var subjectID, targetType, targetID string
	err := tx.QueryRow(ctx, `SELECT request.subject_user_id::text,
		CASE WHEN request.target_role_id IS NOT NULL THEN 'role' ELSE 'group' END,
		COALESCE(request.target_role_id,request.target_group_id)::text
		FROM access_requests request WHERE request.id=$1`, requestID).Scan(&subjectID, &targetType, &targetID)
	if err != nil {
		return nil, fmt.Errorf("resolve access-request audit entities: %w", err)
	}
	return []auditEntityRef{
		{"access_request", requestID, "request"},
		{"user", subjectID, "subject"},
		{targetType, targetID, "target"},
	}, nil
}

func mergeAuditEntityRefs(refs []auditEntityRef) []auditEntityRef {
	merged := map[string]auditEntityRef{}
	for _, ref := range refs {
		if ref.id == "" || ref.typeName == "" {
			continue
		}
		key := ref.typeName + ":" + ref.id
		if existing, ok := merged[key]; ok {
			parts := strings.Split(existing.involvement, ",")
			found := false
			for _, part := range parts {
				found = found || part == ref.involvement
			}
			if !found {
				parts = append(parts, ref.involvement)
				sort.Strings(parts)
				existing.involvement = strings.Join(parts, ",")
				merged[key] = existing
			}
			continue
		}
		merged[key] = ref
	}
	out := make([]auditEntityRef, 0, len(merged))
	for _, ref := range merged {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].typeName == out[j].typeName {
			return out[i].id < out[j].id
		}
		return out[i].typeName < out[j].typeName
	})
	return out
}

func auditEntitySnapshot(ctx context.Context, tx pgx.Tx, ref auditEntityRef) (string, string, error) {
	var name, displayName string
	var err error
	switch ref.typeName {
	case "user":
		err = tx.QueryRow(ctx, `SELECT username,display_name FROM users WHERE id=$1`, ref.id).Scan(&name, &displayName)
	case "group":
		err = tx.QueryRow(ctx, `SELECT name,display_name FROM groups WHERE id=$1`, ref.id).Scan(&name, &displayName)
	case "role":
		err = tx.QueryRow(ctx, `SELECT name,display_name FROM roles WHERE id=$1`, ref.id).Scan(&name, &displayName)
	case "delegation":
		err = tx.QueryRow(ctx, `SELECT role.name || ' in ' || COALESCE(NULLIF(domain.path,''),'(root)'),
			COALESCE(NULLIF(delegation.description,''),'Delegation')
			FROM delegations delegation JOIN roles role ON role.id=delegation.role_id JOIN domains domain ON domain.id=delegation.domain_id
			WHERE delegation.id=$1`, ref.id).Scan(&name, &displayName)
	case "access_request":
		err = tx.QueryRow(ctx, `SELECT id::text,'Access request' FROM access_requests WHERE id=$1`, ref.id).Scan(&name, &displayName)
	case "domain":
		err = tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(path,''),'(root)'),display_name FROM domains WHERE id=$1`, ref.id).Scan(&name, &displayName)
	case "service":
		err = tx.QueryRow(ctx, `SELECT name,display_name FROM services WHERE id=$1`, ref.id).Scan(&name, &displayName)
	default:
		return "", "", fmt.Errorf("unsupported audit entity type %q", ref.typeName)
	}
	if err != nil {
		return "", "", fmt.Errorf("snapshot %s audit entity: %w", ref.typeName, err)
	}
	return name, displayName, nil
}
