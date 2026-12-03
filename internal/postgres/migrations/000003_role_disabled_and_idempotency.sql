-- +goose Up
ALTER TABLE roles DROP CONSTRAINT roles_status_check;
ALTER TABLE roles ADD CONSTRAINT roles_status_check
    CHECK (status IN ('active', 'disabled', 'retired'));

-- Successful create requests are retained long enough for clients to retry a
-- lost response safely. resource_id intentionally has no foreign key because
-- it may identify a user, group, or role.
CREATE TABLE api_idempotency_keys (
    endpoint text NOT NULL,
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    resource_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT transaction_timestamp() + interval '24 hours',
    PRIMARY KEY (endpoint, idempotency_key)
);
CREATE INDEX api_idempotency_keys_expiry_idx ON api_idempotency_keys (expires_at);

-- +goose Down
DROP TABLE api_idempotency_keys;

UPDATE roles SET status = 'active' WHERE status = 'disabled';
ALTER TABLE roles DROP CONSTRAINT roles_status_check;
ALTER TABLE roles ADD CONSTRAINT roles_status_check
    CHECK (status IN ('active', 'retired'));
