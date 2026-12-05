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
	rule, ok := genericKinds[event.Kind()]
	if !ok {
		return nil, fmt.Errorf("unregistered history kind %q", event.Kind())
	}
	return rule(ctx, tx, event.Data)
}

// An entityRule says which catalog entries an entry is about, so it shows in
// their History.
type entityRule func(ctx context.Context, tx pgx.Tx, data map[string]string) ([]auditEntityRef, error)

func fixed(refs func(data map[string]string) []auditEntityRef) entityRule {
	return func(_ context.Context, _ pgx.Tx, data map[string]string) ([]auditEntityRef, error) {
		return refs(data), nil
	}
}

var (
	// noEntity is for entries about Grant as a whole, and for failed
	// sign-ins, which name only a hash of what was typed.
	noEntity = fixed(func(map[string]string) []auditEntityRef { return nil })
	person   = fixed(func(d map[string]string) []auditEntityRef {
		if d["user_id"] == "" {
			return nil
		}
		return []auditEntityRef{{"user", d["user_id"], "user"}}
	})
	domain = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"domain", d["domain_id"], "domain"}}
	})
	domainOwner = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"domain", d["domain_id"], "domain"}, {"user", d["user_id"], "owner"}}
	})
	delegation = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"delegation", d["delegation_id"], "delegation"}, {"role", d["role_id"], "role"}, {"domain", d["domain_id"], "domain"}}
	})
	service = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"service", d["service_id"], "service"}}
	})
	serviceRole = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"service", d["service_id"], "service"}, {"role", d["role_id"], "role"}}
	})
	serviceAudience = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"service", d["service_id"], "service"}, {"group", d["group_id"], "group"}}
	})
	group       = fixed(func(d map[string]string) []auditEntityRef { return []auditEntityRef{{"group", d["group_id"], "group"}} })
	roleOrGroup = func(involvement string) entityRule {
		return fixed(func(d map[string]string) []auditEntityRef {
			var refs []auditEntityRef
			if involvement != "" {
				refs = append(refs, auditEntityRef{"user", d["user_id"], involvement})
			}
			if d["role_id"] != "" {
				return append(refs, auditEntityRef{"role", d["role_id"], "role"})
			}
			return append(refs, auditEntityRef{"group", d["group_id"], "group"})
		})
	}
	membershipEnd = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"user", d["user_id"], "member"}, {"group", d["group_id"], "group"}}
	})
	roleAssignmentEnd = fixed(func(d map[string]string) []auditEntityRef {
		return []auditEntityRef{{"user", d["user_id"], "assignee"}, {"role", d["role_id"], "role"}}
	})
	accessRequest entityRule = func(ctx context.Context, tx pgx.Tx, d map[string]string) ([]auditEntityRef, error) {
		return accessRequestEntityRefs(ctx, tx, d["access_request_id"])
	}
)

// genericKinds lists every kind of generic history entry Grant records, and
// whose History each shows in. Recording a kind not listed fails, and a test
// checks that every kind the code names is listed.
var genericKinds = map[string]entityRule{
	"domain.created": domain, "domain.updated": domain, "domain.retired": domain, "domain.restored": domain,
	"domain_owner.added": domainOwner, "domain_owner.removed": domainOwner,
	"delegation.created": delegation, "delegation.ended": delegation,
	"service.created": service, "service.updated": service, "service.disabled": service, "service.enabled": service,
	"service.role_added": serviceRole, "service.role_removed": serviceRole,
	"service.audience_added": serviceAudience, "service.audience_removed": serviceAudience,
	"access_request.created": accessRequest, "access_request.approved": accessRequest, "access_request.rejected": accessRequest,
	"access_request.cancelled": accessRequest, "approval_decision.recorded": accessRequest,
	"group_password_reset.changed": group,
	"time_limit.changed":           roleOrGroup(""),
	"access_reminder.queued":       roleOrGroup("member"),
	"membership.end_changed":       membershipEnd,
	"role_assignment.end_changed":  roleAssignmentEnd,

	"bootstrap.confirmed": person, "user.pseudonymised": person, "directory_password.set": person,
	"api_token.issued": person, "api_token.comment_changed": person, "api_token.revoked": person,
	"web_session.created": person, "web_session.revoked": person, "web_session.confirmed": person,
	"account_session.created": person, "account_session.revoked": person, "account_session.rotated": person,
	"account_profile.updated":              person,
	"account_email.verification_requested": person, "account_email.verified": person, "account_email.verification_cancelled": person,
	"account_email.change_requested": person, "account_email.change_resent": person, "account_email.change_cancelled": person,
	"account_email.new_mailbox_confirmed": person, "account_email.previous_address_confirmed": person, "account_email.change_activated": person,
	"account_enrollment.invited": person, "account_enrollment.mailbox_proved": person,
	"account_recovery.issued": person, "account_recovery.refused": person, "account_recovery.mailbox_proved": person,
	"account_reset_link.made": person, "account_reset_link.opened": person,
	"oidc_identity.linked": person, "oidc_identity.unlinked": person, "oidc_identity.mismatch": person, "oidc_identity.link_allowed": person, "oidc_identity.link_withdrawn": person,
	"service_password.changed": person, "service_password.shown": person, "service_password.written": person,
	"sign_in.unlocked": person, "sign_in.sessions_ended": person,
	"person_password.claimed": person, "person_password.succeeded": person, "person_password.rejected": person,
	"person_password.not_sent": person, "person_password.uncertain": person, "person_password.quarantined": person,
	"person_password.resolved": person, "person_password.unconfirmed": person,

	"builtin_login.failed": noEntity, "ldap_login.failed": noEntity, "oidc_login.failed": noEntity, "account_login.failed": noEntity,
	"sign_in.changed": noEntity, "account_portal.disabled": noEntity, "directory.imported": noEntity,
	"ldap_sync.started": noEntity, "ldap_sync.stopped": noEntity, "ldap_sync.resumed": noEntity, "ldap_sync.takeover_confirmed": noEntity, "ldap_sync.behind": noEntity,
	"person_password_policy.changed": noEntity, "person_password_policy.applied": noEntity, "person_password_policy.failed": noEntity,
}

// databaseKinds are written by database triggers, with the rows that say
// whose History they belong in (migrations 000033 and 000035), when a
// set-password link or a reset ends. The code only reads them.
var databaseKinds = map[string]bool{"account_enrollment.ended": true, "account_recovery.ended": true}

// GenericKinds lists the generic kinds, sorted.
func GenericKinds() []string {
	kinds := make([]string, 0, len(genericKinds))
	for kind := range genericKinds {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	return kinds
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
