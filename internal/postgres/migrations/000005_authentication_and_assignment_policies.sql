-- +goose Up
CREATE TABLE api_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    name text NOT NULL CHECK (name = lower(btrim(name)) AND name <> ''),
    token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32),
    token_hint text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz,
    revoked_at timestamptz,
    last_used_at timestamptz,
    UNIQUE (token_hash)
);
CREATE UNIQUE INDEX api_tokens_active_name_unique
    ON api_tokens (user_id, name) WHERE revoked_at IS NULL;
CREATE INDEX api_tokens_active_lookup_idx
    ON api_tokens (token_hash) WHERE revoked_at IS NULL;

CREATE TABLE policies (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL CHECK (name = lower(btrim(name)) AND name <> ''),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    description text NOT NULL DEFAULT '',
    type text NOT NULL CHECK (type = 'assignment'),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'retired')),
    active_version_id uuid,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE UNIQUE INDEX policies_name_ci_unique ON policies (lower(name));

CREATE TABLE policy_versions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    policy_id uuid NOT NULL REFERENCES policies(id),
    version integer NOT NULL CHECK (version > 0),
    status text NOT NULL CHECK (status IN ('active', 'superseded')),
    self_service boolean NOT NULL,
    reason_required boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    activated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    UNIQUE (policy_id, version)
);
ALTER TABLE policies ADD CONSTRAINT policies_active_version_fk
    FOREIGN KEY (active_version_id) REFERENCES policy_versions(id);
CREATE UNIQUE INDEX policy_versions_one_active
    ON policy_versions (policy_id) WHERE status = 'active';

CREATE TABLE assignment_policy_targets (
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    role_id uuid REFERENCES roles(id),
    group_id uuid REFERENCES groups(id),
    CHECK ((role_id IS NOT NULL)::integer + (group_id IS NOT NULL)::integer = 1),
    UNIQUE NULLS NOT DISTINCT (policy_version_id, role_id, group_id)
);
CREATE INDEX assignment_policy_role_targets_idx
    ON assignment_policy_targets (role_id) WHERE role_id IS NOT NULL;
CREATE INDEX assignment_policy_group_targets_idx
    ON assignment_policy_targets (group_id) WHERE group_id IS NOT NULL;

CREATE TABLE assignment_policy_on_behalf_roles (
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    PRIMARY KEY (policy_version_id, role_id)
);

CREATE TABLE approval_steps (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    step_order integer NOT NULL CHECK (step_order > 0),
    approvals_required integer NOT NULL CHECK (approvals_required > 0),
    requester_may_approve boolean NOT NULL DEFAULT false,
    subject_may_approve boolean NOT NULL DEFAULT false,
    UNIQUE (policy_version_id, step_order)
);

CREATE TABLE approval_step_roles (
    approval_step_id uuid NOT NULL REFERENCES approval_steps(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    PRIMARY KEY (approval_step_id, role_id)
);

CREATE TABLE access_requests (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    requester_user_id uuid NOT NULL REFERENCES users(id),
    subject_user_id uuid NOT NULL REFERENCES users(id),
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    target_role_id uuid REFERENCES roles(id),
    target_group_id uuid REFERENCES groups(id),
    reason text NOT NULL DEFAULT '',
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled')),
    idempotency_key text NOT NULL,
    request_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    resolved_at timestamptz,
    CHECK ((target_role_id IS NOT NULL)::integer + (target_group_id IS NOT NULL)::integer = 1),
    UNIQUE (requester_user_id, idempotency_key)
);
CREATE INDEX access_requests_status_idx ON access_requests (status, created_at);

CREATE TABLE approval_decisions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    access_request_id uuid NOT NULL REFERENCES access_requests(id),
    approval_step_id uuid NOT NULL REFERENCES approval_steps(id),
    approver_user_id uuid NOT NULL REFERENCES users(id),
    decision text NOT NULL CHECK (decision IN ('approve', 'reject')),
    reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    UNIQUE (access_request_id, approval_step_id, approver_user_id)
);

ALTER TABLE user_role_assignments
    ADD COLUMN access_request_id uuid REFERENCES access_requests(id);
ALTER TABLE user_group_memberships
    ADD COLUMN access_request_id uuid REFERENCES access_requests(id);
CREATE UNIQUE INDEX user_role_assignments_request_unique
    ON user_role_assignments (access_request_id) WHERE access_request_id IS NOT NULL;
CREATE UNIQUE INDEX user_group_memberships_request_unique
    ON user_group_memberships (access_request_id) WHERE access_request_id IS NOT NULL;

CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    event_type text NOT NULL,
    actor_user_id uuid REFERENCES users(id),
    payload jsonb NOT NULL,
    occurred_at timestamptz NOT NULL
);
CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at, id);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_user_id, occurred_at);

-- +goose Down
DROP TABLE audit_events;
DROP INDEX user_group_memberships_request_unique;
DROP INDEX user_role_assignments_request_unique;
ALTER TABLE user_group_memberships DROP COLUMN access_request_id;
ALTER TABLE user_role_assignments DROP COLUMN access_request_id;
DROP TABLE approval_decisions;
DROP TABLE access_requests;
DROP TABLE approval_step_roles;
DROP TABLE approval_steps;
DROP TABLE assignment_policy_on_behalf_roles;
DROP TABLE assignment_policy_targets;
ALTER TABLE policies DROP CONSTRAINT policies_active_version_fk;
DROP TABLE policy_versions;
DROP TABLE policies;
DROP TABLE api_tokens;
