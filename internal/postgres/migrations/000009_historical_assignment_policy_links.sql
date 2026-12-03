-- +goose Up
-- Migration 8 linked approved membership/assignment events back to their
-- access request. Also associate those historical activation events with the
-- immutable policy that authorized the request, matching new recorder output.
INSERT INTO audit_event_entities
SELECT event.id,'policy',policy.id,'policy',policy.name,policy.display_name
FROM audit_events event
JOIN user_role_assignments assignment ON assignment.id=(event.payload->>'relationship_id')::uuid
JOIN access_requests request ON request.id=assignment.access_request_id
JOIN policy_versions version ON version.id=request.policy_version_id
JOIN policies policy ON policy.id=version.policy_id
WHERE event.event_type LIKE 'role_assignment.%'
ON CONFLICT DO NOTHING;

INSERT INTO audit_event_entities
SELECT event.id,'policy',policy.id,'policy',policy.name,policy.display_name
FROM audit_events event
JOIN user_group_memberships membership ON membership.id=(event.payload->>'relationship_id')::uuid
JOIN access_requests request ON request.id=membership.access_request_id
JOIN policy_versions version ON version.id=request.policy_version_id
JOIN policies policy ON policy.id=version.policy_id
WHERE event.event_type LIKE 'membership.%'
ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM audit_event_entities entity
USING audit_events event
WHERE entity.audit_event_id=event.id
  AND entity.entity_type='policy'
  AND entity.involvement='policy'
  AND event.event_type LIKE ANY (ARRAY['role_assignment.%','membership.%']);
