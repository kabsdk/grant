-- +goose Up
CREATE TABLE ldap_reconciliation_runs (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    trigger text NOT NULL CHECK (trigger IN ('startup', 'periodic')),
    mode text NOT NULL CHECK (mode IN ('additive', 'authoritative')),
    status text NOT NULL CHECK (status IN ('running', 'succeeded', 'degraded', 'failed')),
    desired_groups integer NOT NULL DEFAULT 0 CHECK (desired_groups >= 0),
    desired_memberships integer NOT NULL DEFAULT 0 CHECK (desired_memberships >= 0),
    observed_groups integer NOT NULL DEFAULT 0 CHECK (observed_groups >= 0),
    groups_created integer NOT NULL DEFAULT 0 CHECK (groups_created >= 0),
    groups_deleted integer NOT NULL DEFAULT 0 CHECK (groups_deleted >= 0),
    memberships_added integer NOT NULL DEFAULT 0 CHECK (memberships_added >= 0),
    memberships_removed integer NOT NULL DEFAULT 0 CHECK (memberships_removed >= 0),
    error_count integer NOT NULL DEFAULT 0 CHECK (error_count >= 0),
    error_summary text NOT NULL DEFAULT '' CHECK (char_length(error_summary) <= 4000),
    started_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    finished_at timestamptz,
    CHECK ((status = 'running') = (finished_at IS NULL))
);
CREATE INDEX ldap_reconciliation_runs_started_idx
    ON ldap_reconciliation_runs (started_at DESC, id DESC);

CREATE TABLE ldap_reconciler_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    mode text NOT NULL DEFAULT 'additive' CHECK (mode IN ('additive', 'authoritative')),
    interval_seconds integer NOT NULL DEFAULT 300 CHECK (interval_seconds >= 10),
    endpoint text NOT NULL DEFAULT '',
    groups_base_dn text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'disabled' CHECK (status IN ('disabled', 'idle', 'running', 'succeeded', 'degraded', 'failed')),
    current_run_id uuid REFERENCES ldap_reconciliation_runs(id) ON DELETE SET NULL,
    last_run_id uuid REFERENCES ldap_reconciliation_runs(id) ON DELETE SET NULL,
    last_success_at timestamptz,
    next_run_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    CHECK ((status = 'running') = (current_run_id IS NOT NULL))
);
INSERT INTO ldap_reconciler_state(singleton) VALUES(true);

-- +goose Down
DROP TABLE ldap_reconciler_state;
DROP TABLE ldap_reconciliation_runs;
