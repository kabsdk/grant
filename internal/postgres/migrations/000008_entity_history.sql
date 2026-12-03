-- +goose Up
ALTER TABLE audit_events
    ADD COLUMN source text NOT NULL DEFAULT 'unknown'
    CHECK (source IN ('api', 'ui', 'cli', 'system', 'unknown'));

CREATE TABLE audit_event_entities (
    audit_event_id uuid NOT NULL REFERENCES audit_events(id) ON DELETE RESTRICT,
    entity_type text NOT NULL CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'access_request')),
    entity_id uuid NOT NULL,
    involvement text NOT NULL CHECK (btrim(involvement) <> ''),
    canonical_name text NOT NULL CHECK (btrim(canonical_name) <> ''),
    display_name text NOT NULL DEFAULT '',
    PRIMARY KEY (audit_event_id, entity_type, entity_id)
);
CREATE INDEX audit_event_entities_timeline_idx
    ON audit_event_entities (entity_type, entity_id, audit_event_id DESC);

-- Resource lifecycle events.
INSERT INTO audit_event_entities
SELECT event.id,'user',usr.id,'resource',usr.username,usr.display_name
FROM audit_events event JOIN users usr ON usr.id=(event.payload->>'resource_id')::uuid
WHERE event.event_type LIKE 'user.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'group',grp.id,'resource',grp.name,grp.display_name
FROM audit_events event JOIN groups grp ON grp.id=(event.payload->>'resource_id')::uuid
WHERE event.event_type LIKE 'group.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'resource',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'resource_id')::uuid
WHERE event.event_type LIKE 'role.%'
ON CONFLICT DO NOTHING;

-- Direct memberships, assignments, and grants. Both ends receive the event.
INSERT INTO audit_event_entities
SELECT event.id,'user',usr.id,'member',usr.username,usr.display_name
FROM audit_events event JOIN users usr ON usr.id=(event.payload->>'left_id')::uuid
WHERE event.event_type LIKE 'membership.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'group',grp.id,'group',grp.name,grp.display_name
FROM audit_events event JOIN groups grp ON grp.id=(event.payload->>'right_id')::uuid
WHERE event.event_type LIKE 'membership.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'user',usr.id,'assignee',usr.username,usr.display_name
FROM audit_events event JOIN users usr ON usr.id=(event.payload->>'left_id')::uuid
WHERE event.event_type LIKE 'role_assignment.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'role',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'right_id')::uuid
WHERE event.event_type LIKE 'role_assignment.%'
ON CONFLICT DO NOTHING;

INSERT INTO audit_event_entities
SELECT event.id,'group',grp.id,'source',grp.name,grp.display_name
FROM audit_events event JOIN groups grp ON grp.id=(event.payload->>'left_id')::uuid
WHERE event.event_type LIKE 'group_grant.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'group',grp.id,'granted',grp.name,grp.display_name
FROM audit_events event JOIN groups grp ON grp.id=(event.payload->>'right_id')::uuid
WHERE event.event_type LIKE 'group_grant.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'source',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'left_id')::uuid
WHERE event.event_type LIKE 'role_grant.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'granted',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'right_id')::uuid
WHERE event.event_type LIKE 'role_grant.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'source',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'left_id')::uuid
WHERE event.event_type LIKE 'role_group_grant.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'group',grp.id,'granted',grp.name,grp.display_name
FROM audit_events event JOIN groups grp ON grp.id=(event.payload->>'right_id')::uuid
WHERE event.event_type LIKE 'role_group_grant.%'
ON CONFLICT DO NOTHING;

-- Policy history, including each governed target.
INSERT INTO audit_event_entities
SELECT event.id,'policy',policy.id,'policy',policy.name,policy.display_name
FROM audit_events event JOIN policies policy ON policy.id=(event.payload->>'policy_id')::uuid
WHERE event.event_type LIKE 'policy.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,
       CASE WHEN target.role_id IS NOT NULL THEN 'role' ELSE 'group' END,
       COALESCE(target.role_id,target.group_id),'target',
       COALESCE(role.name,grp.name),COALESCE(role.display_name,grp.display_name)
FROM audit_events event
JOIN assignment_policy_targets target ON target.policy_version_id=(event.payload->>'policy_version_id')::uuid
LEFT JOIN roles role ON role.id=target.role_id
LEFT JOIN groups grp ON grp.id=target.group_id
WHERE event.event_type LIKE 'policy.%'
ON CONFLICT DO NOTHING;

-- Access-request events appear on the request, subject, target, and policy.
INSERT INTO audit_event_entities
SELECT event.id,'access_request',request.id,'request',request.id::text,'Access request'
FROM audit_events event JOIN access_requests request ON request.id=(event.payload->>'access_request_id')::uuid
WHERE event.payload ? 'access_request_id'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'user',subject.id,'subject',subject.username,subject.display_name
FROM audit_events event
JOIN access_requests request ON request.id=(event.payload->>'access_request_id')::uuid
JOIN users subject ON subject.id=request.subject_user_id
WHERE event.payload ? 'access_request_id'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,CASE WHEN request.target_role_id IS NOT NULL THEN 'role' ELSE 'group' END,
       COALESCE(request.target_role_id,request.target_group_id),'target',
       COALESCE(role.name,grp.name),COALESCE(role.display_name,grp.display_name)
FROM audit_events event
JOIN access_requests request ON request.id=(event.payload->>'access_request_id')::uuid
LEFT JOIN roles role ON role.id=request.target_role_id
LEFT JOIN groups grp ON grp.id=request.target_group_id
WHERE event.payload ? 'access_request_id'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'policy',policy.id,'policy',policy.name,policy.display_name
FROM audit_events event
JOIN access_requests request ON request.id=(event.payload->>'access_request_id')::uuid
JOIN policy_versions version ON version.id=request.policy_version_id
JOIN policies policy ON policy.id=version.policy_id
WHERE event.payload ? 'access_request_id'
ON CONFLICT DO NOTHING;

-- Approved assignment events also link back to their governing request.
INSERT INTO audit_event_entities
SELECT event.id,'access_request',request.id,'request',request.id::text,'Access request'
FROM audit_events event
JOIN user_role_assignments assignment ON assignment.id=(event.payload->>'relationship_id')::uuid
JOIN access_requests request ON request.id=assignment.access_request_id
WHERE event.event_type LIKE 'role_assignment.%'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'access_request',request.id,'request',request.id::text,'Access request'
FROM audit_events event
JOIN user_group_memberships membership ON membership.id=(event.payload->>'relationship_id')::uuid
JOIN access_requests request ON request.id=membership.access_request_id
WHERE event.event_type LIKE 'membership.%'
ON CONFLICT DO NOTHING;

-- Authentication/bootstrap events that are attributable to a concrete user or role.
INSERT INTO audit_event_entities
SELECT event.id,'user',usr.id,'user',usr.username,usr.display_name
FROM audit_events event JOIN users usr ON usr.id=(event.payload->>'user_id')::uuid
WHERE event.event_type IN ('api_token.issued','builtin_password.changed','web_session.created','bootstrap.confirmed')
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'role',role.id,'role',role.name,role.display_name
FROM audit_events event JOIN roles role ON role.id=(event.payload->>'role_id')::uuid
WHERE event.event_type='bootstrap.confirmed'
ON CONFLICT DO NOTHING;
INSERT INTO audit_event_entities
SELECT event.id,'user',usr.id,'user',usr.username,usr.display_name
FROM audit_events event
JOIN web_sessions session ON session.id=(event.payload->>'session_id')::uuid
JOIN users usr ON usr.id=session.user_id
WHERE event.event_type='web_session.revoked'
ON CONFLICT DO NOTHING;

-- +goose Down
DROP TABLE audit_event_entities;
ALTER TABLE audit_events DROP COLUMN source;
