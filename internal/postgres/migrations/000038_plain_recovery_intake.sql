-- +goose Up
-- Recovery requests keep the typed username, unencrypted, only until the
-- worker processes it or five minutes pass. Anyone who can read this table can
-- already read every account, so a separate key added work without protection.
-- Requests queued under the old key are expired; people can ask again.
UPDATE account_recovery_intake SET state='expired',payload=NULL,lease_id=NULL,lease_until=NULL WHERE payload IS NOT NULL;
ALTER TABLE account_recovery_intake DROP COLUMN key_id, DROP COLUMN payload;
ALTER TABLE account_recovery_intake ADD COLUMN username text
    CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,62}$');
ALTER TABLE account_recovery_intake ADD CONSTRAINT account_recovery_intake_erased
    CHECK (state NOT IN ('completed','expired') OR username IS NULL);
CREATE INDEX account_recovery_intake_dispatch ON account_recovery_intake(created_at) WHERE username IS NOT NULL;

-- +goose Down
DROP INDEX account_recovery_intake_dispatch;
UPDATE account_recovery_intake SET state='expired',username=NULL,lease_id=NULL,lease_until=NULL WHERE username IS NOT NULL;
ALTER TABLE account_recovery_intake DROP CONSTRAINT account_recovery_intake_erased;
ALTER TABLE account_recovery_intake DROP COLUMN username;
ALTER TABLE account_recovery_intake ADD COLUMN key_id text NOT NULL DEFAULT '0000000000000000' CHECK (key_id ~ '^[a-f0-9]{16}$'),
    ADD COLUMN payload bytea CHECK (octet_length(payload) BETWEEN 29 AND 2048);
ALTER TABLE account_recovery_intake ALTER COLUMN key_id DROP DEFAULT;
ALTER TABLE account_recovery_intake ADD CONSTRAINT account_recovery_intake_check1
    CHECK (state NOT IN ('completed','expired') OR payload IS NULL);
CREATE INDEX account_recovery_intake_dispatch ON account_recovery_intake(created_at) WHERE payload IS NOT NULL;
