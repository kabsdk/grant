package change

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

type ResourceType string
type ResourceAction string
type RelationshipType string
type RelationshipAction string

const (
	User  ResourceType = "user"
	Group ResourceType = "group"
	Role  ResourceType = "role"

	Created  ResourceAction = "created"
	Updated  ResourceAction = "updated"
	Active   ResourceAction = "active"
	Disabled ResourceAction = "disabled"
	Retired  ResourceAction = "retired"
	Restored ResourceAction = "restored"

	Membership     RelationshipType = "membership"
	RoleAssignment RelationshipType = "role_assignment"
	GroupGrant     RelationshipType = "group_grant"
	RoleGroupGrant RelationshipType = "role_group_grant"

	Added   RelationshipAction = "added"
	Removed RelationshipAction = "removed"
)

// Event is a closed, typed description of a transition that is committed with
// its command. Concrete events contain only stable identifiers.
type Event interface {
	Kind() string
	OccurredAt() time.Time
}

// GenericEvent covers security and governance transitions whose fields do not
// fit the catalog resource/relationship event shapes. Data must contain only
// stable identifiers and non-secret decision metadata.
type GenericEvent struct {
	EventKind string
	Data      map[string]string
	At        time.Time
}

func (e GenericEvent) Kind() string          { return e.EventKind }
func (e GenericEvent) OccurredAt() time.Time { return e.At }

func NewGenericEvent(kind string, data map[string]string, at time.Time) (Event, error) {
	if len(strings.Split(kind, ".")) != 2 || strings.TrimSpace(kind) != kind {
		return nil, fmt.Errorf("invalid generic change kind %q", kind)
	}
	return GenericEvent{EventKind: kind, Data: data, At: at}, nil
}

type ResourceEvent struct {
	Resource   ResourceType
	Action     ResourceAction
	ResourceID string
	At         time.Time
}

func (e ResourceEvent) Kind() string          { return string(e.Resource) + "." + string(e.Action) }
func (e ResourceEvent) OccurredAt() time.Time { return e.At }

type RelationshipEvent struct {
	Relationship   RelationshipType
	Action         RelationshipAction
	RelationshipID string
	LeftID         string
	RightID        string
	At             time.Time
}

func (e RelationshipEvent) Kind() string          { return string(e.Relationship) + "." + string(e.Action) }
func (e RelationshipEvent) OccurredAt() time.Time { return e.At }

// NewEvent converts the application's compact command metadata into one of
// the concrete event types above. Unknown event names fail the transaction.
func NewEvent(kind string, data map[string]string, at time.Time) (Event, error) {
	parts := strings.Split(kind, ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid change kind %q", kind)
	}
	switch ResourceType(parts[0]) {
	case User, Group, Role:
		action := ResourceAction(parts[1])
		if action != Created && action != Updated && action != Active && action != Disabled && action != Retired && action != Restored {
			return nil, fmt.Errorf("invalid resource change kind %q", kind)
		}
		id := data[parts[0]+"_id"]
		if id == "" {
			return nil, fmt.Errorf("change %q has no resource ID", kind)
		}
		return ResourceEvent{Resource: ResourceType(parts[0]), Action: action, ResourceID: id, At: at}, nil
	}
	relationship := RelationshipType(parts[0])
	action := RelationshipAction(parts[1])
	if action != Added && action != Removed {
		return nil, fmt.Errorf("invalid relationship change kind %q", kind)
	}
	var left, right string
	switch relationship {
	case Membership:
		left, right = data["user_id"], data["group_id"]
	case RoleAssignment:
		left, right = data["user_id"], data["role_id"]
	case GroupGrant:
		left, right = data["source_group_id"], data["granted_group_id"]
	case RoleGroupGrant:
		left, right = data["source_role_id"], data["granted_group_id"]
	default:
		return nil, fmt.Errorf("invalid relationship change kind %q", kind)
	}
	if data["relationship_id"] == "" || left == "" || right == "" {
		return nil, fmt.Errorf("change %q has incomplete identifiers", kind)
	}
	return RelationshipEvent{Relationship: relationship, Action: action, RelationshipID: data["relationship_id"], LeftID: left, RightID: right, At: at}, nil
}

// Recorder participates in the command's database transaction. A returned
// error aborts that transaction. This is deliberately not an event bus.
type Recorder interface {
	Record(context.Context, pgx.Tx, Event) error
}

type NoopRecorder struct{}

func (NoopRecorder) Record(context.Context, pgx.Tx, Event) error { return nil }

type actorContextKey struct{}
type sourceContextKey struct{}
type credentialContextKey struct{}

type credential struct{ kind, id string }

// WithActor records the authenticated user responsible for commands invoked
// through an adapter. System/bootstrap commands intentionally have no actor.
func WithActor(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, actorContextKey{}, userID)
}

func Actor(ctx context.Context) string {
	value, _ := ctx.Value(actorContextKey{}).(string)
	return value
}

// WithSource identifies the adapter that accepted a command. Besides being
// audit metadata, it keeps API and UI commands from ever running without an
// actor: only "cli" and "system" commands may.
func WithSource(ctx context.Context, source string) context.Context {
	switch source {
	case "api", "ui", "cli", "system", "account":
		return context.WithValue(ctx, sourceContextKey{}, source)
	default:
		return context.WithValue(ctx, sourceContextKey{}, "unknown")
	}
}

func Source(ctx context.Context) string {
	value, _ := ctx.Value(sourceContextKey{}).(string)
	if value == "" {
		return "system"
	}
	return value
}

// WithCredential records which credential authenticated the actor: an API
// token or browser session ID, a password sign-in, or command-line database
// access. It is audit metadata only and never carries secret material.
func WithCredential(ctx context.Context, kind, id string) context.Context {
	switch kind {
	case "api_token", "web_session", "builtin_password", "ldap_password", "oidc", "cli", "account_session":
	default:
		kind, id = "", ""
	}
	return context.WithValue(ctx, credentialContextKey{}, credential{kind: kind, id: id})
}

func Credential(ctx context.Context) (kind, id string) {
	value, _ := ctx.Value(credentialContextKey{}).(credential)
	return value.kind, value.id
}

// PostgresRecorder writes the audit record through the command transaction,
// so a security-relevant mutation and its audit event commit or roll back
// together.
type PostgresRecorder struct{}

func (PostgresRecorder) Record(ctx context.Context, tx pgx.Tx, event Event) error {
	payload := map[string]any{}
	switch value := event.(type) {
	case ResourceEvent:
		payload["resource_type"] = value.Resource
		payload["resource_id"] = value.ResourceID
	case RelationshipEvent:
		payload["relationship_type"] = value.Relationship
		payload["relationship_id"] = value.RelationshipID
		payload["left_id"] = value.LeftID
		payload["right_id"] = value.RightID
	case GenericEvent:
		for key, item := range value.Data {
			payload[key] = item
		}
	default:
		return fmt.Errorf("unsupported audit event type %T", event)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	credentialType, credentialID := Credential(ctx)
	var eventID string
	err = tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,payload,occurred_at,source,credential_type,credential_id)
		VALUES($1,NULLIF($2,'')::uuid,$3,$4,$5,NULLIF($6,''),NULLIF($7,'')::uuid) RETURNING id::text`,
		event.Kind(), Actor(ctx), encoded, event.OccurredAt(), Source(ctx), credentialType, credentialID).Scan(&eventID)
	if err != nil {
		return err
	}
	return recordAuditEventEntities(ctx, tx, eventID, event)
}

type CaptureRecorder struct {
	mu     sync.Mutex
	Events []Event
	Err    error
}

func (r *CaptureRecorder) Record(_ context.Context, _ pgx.Tx, event Event) error {
	if r.Err != nil {
		return r.Err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Events = append(r.Events, event)
	return nil
}

func (r *CaptureRecorder) Snapshot() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.Events...)
}
