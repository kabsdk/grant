-- +goose Up
-- Grant always syncs with its directory, so there is no switch left to record.
UPDATE ldap_reconciler_state SET status = 'idle' WHERE status = 'disabled';
ALTER TABLE ldap_reconciler_state
    DROP COLUMN enabled,
    ALTER COLUMN status SET DEFAULT 'idle',
    DROP CONSTRAINT ldap_reconciler_state_status_check,
    ADD CONSTRAINT ldap_reconciler_state_status_check
        CHECK (status IN ('idle', 'running', 'succeeded', 'degraded', 'failed', 'waiting'));

-- +goose Down
ALTER TABLE ldap_reconciler_state
    ADD COLUMN enabled boolean NOT NULL DEFAULT false,
    ALTER COLUMN status SET DEFAULT 'disabled',
    DROP CONSTRAINT ldap_reconciler_state_status_check,
    ADD CONSTRAINT ldap_reconciler_state_status_check
        CHECK (status IN ('disabled', 'idle', 'running', 'succeeded', 'degraded', 'failed', 'waiting'));
UPDATE ldap_reconciler_state SET enabled = true;
