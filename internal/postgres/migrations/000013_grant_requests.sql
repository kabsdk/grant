-- +goose Up
-- A grant into a role or group that an assignment policy protects needs the
-- approval of that policy's approvers, just like an assignment does. Such a
-- grant is a request of kind 'grant': it has a source role or group instead of
-- a subject user. Otherwise an administrator could bundle protected access
-- into a freely assignable role and skip the approvers.
ALTER TABLE access_requests
    ADD COLUMN kind text NOT NULL DEFAULT 'assignment' CHECK (kind IN ('assignment', 'grant')),
    ADD COLUMN source_role_id uuid REFERENCES roles(id),
    ADD COLUMN source_group_id uuid REFERENCES groups(id),
    ALTER COLUMN subject_user_id DROP NOT NULL,
    ADD CONSTRAINT access_requests_kind_shape CHECK (
        (kind = 'assignment' AND subject_user_id IS NOT NULL
            AND source_role_id IS NULL AND source_group_id IS NULL)
        OR (kind = 'grant' AND subject_user_id IS NULL
            AND (source_role_id IS NOT NULL)::integer + (source_group_id IS NOT NULL)::integer = 1
            -- Groups never grant roles.
            AND NOT (source_group_id IS NOT NULL AND target_role_id IS NOT NULL))
    );

DROP INDEX access_requests_one_pending_unique;
CREATE UNIQUE INDEX access_requests_one_pending_unique
    ON access_requests (subject_user_id, source_role_id, source_group_id, target_role_id, target_group_id) NULLS NOT DISTINCT
    WHERE status = 'pending';

ALTER TABLE group_grants ADD COLUMN access_request_id uuid REFERENCES access_requests(id);
ALTER TABLE role_grants ADD COLUMN access_request_id uuid REFERENCES access_requests(id);
ALTER TABLE role_group_grants ADD COLUMN access_request_id uuid REFERENCES access_requests(id);

-- +goose Down
ALTER TABLE role_group_grants DROP COLUMN access_request_id;
ALTER TABLE role_grants DROP COLUMN access_request_id;
ALTER TABLE group_grants DROP COLUMN access_request_id;
DELETE FROM approval_decisions
WHERE access_request_id IN (SELECT id FROM access_requests WHERE kind = 'grant');
DELETE FROM access_requests WHERE kind = 'grant';
DROP INDEX access_requests_one_pending_unique;
ALTER TABLE access_requests
    DROP CONSTRAINT access_requests_kind_shape,
    DROP COLUMN source_group_id,
    DROP COLUMN source_role_id,
    DROP COLUMN kind,
    ALTER COLUMN subject_user_id SET NOT NULL;
CREATE UNIQUE INDEX access_requests_one_pending_unique
    ON access_requests (subject_user_id, target_role_id, target_group_id) NULLS NOT DISTINCT
    WHERE status = 'pending';
