-- +goose Up
-- Grant is always authoritative for its LDAP subtrees, so the sync mode goes.
-- What it protected is kept as one fact: sync_started_at is unset while Grant
-- has never synced. A never-synced Grant that finds user or group entries
-- writes nothing and records them (found_*); it starts only after a root
-- owner agrees to delete that many entries (confirmed_entries).
ALTER TABLE ldap_reconciler_state
    ADD COLUMN sync_started_at timestamptz,
    ADD COLUMN found_users integer NOT NULL DEFAULT 0 CHECK (found_users >= 0),
    ADD COLUMN found_groups integer NOT NULL DEFAULT 0 CHECK (found_groups >= 0),
    ADD COLUMN found_entries text[] NOT NULL DEFAULT '{}',
    ADD COLUMN confirmed_entries integer CHECK (confirmed_entries > 0);

-- An installation that already ran authoritative sync owns its subtrees. One
-- that only ever added (or never ran) is asked before anything is deleted.
UPDATE ldap_reconciler_state SET sync_started_at = transaction_timestamp()
WHERE mode = 'authoritative' AND EXISTS (
    SELECT 1 FROM ldap_reconciliation_runs
    WHERE mode = 'authoritative' AND status IN ('succeeded', 'degraded'));

ALTER TABLE ldap_reconciler_state
    DROP COLUMN mode,
    DROP CONSTRAINT ldap_reconciler_state_status_check,
    ADD CONSTRAINT ldap_reconciler_state_status_check
        CHECK (status IN ('disabled', 'idle', 'running', 'succeeded', 'degraded', 'failed', 'waiting'));
ALTER TABLE ldap_reconciliation_runs
    DROP COLUMN mode,
    DROP CONSTRAINT ldap_reconciliation_runs_status_check,
    ADD CONSTRAINT ldap_reconciliation_runs_status_check
        CHECK (status IN ('running', 'succeeded', 'degraded', 'failed', 'waiting'));

-- Directory readers get a fixed list of attributes, no longer everything
-- but the password.
UPDATE groups SET description = 'Read users and groups in the directory, never passwords.',
    revision = revision + 1, updated_at = transaction_timestamp()
WHERE name = 'g_ldap_reader' AND description = 'Read the whole directory, except password hashes.';

-- +goose Down
UPDATE groups SET description = 'Read the whole directory, except password hashes.',
    revision = revision + 1, updated_at = transaction_timestamp()
WHERE name = 'g_ldap_reader' AND description = 'Read users and groups in the directory, never passwords.';
UPDATE ldap_reconciliation_runs SET status = 'degraded' WHERE status = 'waiting';
UPDATE ldap_reconciler_state SET status = 'degraded' WHERE status = 'waiting';
ALTER TABLE ldap_reconciliation_runs
    DROP CONSTRAINT ldap_reconciliation_runs_status_check,
    ADD CONSTRAINT ldap_reconciliation_runs_status_check
        CHECK (status IN ('running', 'succeeded', 'degraded', 'failed')),
    ADD COLUMN mode text NOT NULL DEFAULT 'authoritative' CHECK (mode IN ('additive', 'authoritative'));
ALTER TABLE ldap_reconciler_state
    DROP CONSTRAINT ldap_reconciler_state_status_check,
    ADD CONSTRAINT ldap_reconciler_state_status_check
        CHECK (status IN ('disabled', 'idle', 'running', 'succeeded', 'degraded', 'failed')),
    ADD COLUMN mode text NOT NULL DEFAULT 'authoritative' CHECK (mode IN ('additive', 'authoritative')),
    DROP COLUMN confirmed_entries,
    DROP COLUMN found_entries,
    DROP COLUMN found_groups,
    DROP COLUMN found_users,
    DROP COLUMN sync_started_at;
