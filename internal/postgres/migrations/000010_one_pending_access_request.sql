-- +goose Up
-- A subject may have at most one pending request per target. Before this
-- index, two concurrent submissions could both pass the application check and
-- the later one could never be approved. Keep the oldest duplicate, cancel the
-- rest, and audit each cancellation so the index can be built.
WITH ranked AS (
    SELECT id, row_number() OVER (
        PARTITION BY subject_user_id, target_role_id, target_group_id
        ORDER BY created_at, id) AS position
    FROM access_requests
    WHERE status = 'pending'
), cancelled AS (
    UPDATE access_requests request
    SET status = 'cancelled', resolved_at = transaction_timestamp()
    FROM ranked
    WHERE ranked.id = request.id AND ranked.position > 1
    RETURNING request.id
), events AS (
    INSERT INTO audit_events(event_type, actor_user_id, payload, occurred_at, source)
    SELECT 'access_request.cancelled', NULL,
           jsonb_build_object('access_request_id', id::text, 'reason', 'duplicate_pending_request'),
           transaction_timestamp(), 'system'
    FROM cancelled
    RETURNING id, (payload->>'access_request_id')::uuid AS access_request_id
)
INSERT INTO audit_event_entities(audit_event_id, entity_type, entity_id, involvement, canonical_name, display_name)
SELECT id, 'access_request', access_request_id, 'request', access_request_id::text, 'Access request'
FROM events;

CREATE UNIQUE INDEX access_requests_one_pending_unique
    ON access_requests (subject_user_id, target_role_id, target_group_id) NULLS NOT DISTINCT
    WHERE status = 'pending';

-- +goose Down
DROP INDEX access_requests_one_pending_unique;
