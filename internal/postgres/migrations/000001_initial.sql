-- +goose Up
CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    username text NOT NULL CHECK (username = lower(btrim(username)) AND username <> ''),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    email text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'retired')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE UNIQUE INDEX users_username_ci_unique ON users (lower(username));

CREATE TABLE groups (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL CHECK (name = lower(btrim(name)) AND name <> ''),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    description text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE UNIQUE INDEX groups_name_ci_unique ON groups (lower(name));

CREATE TABLE roles (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL CHECK (name = lower(btrim(name)) AND name <> ''),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    description text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE UNIQUE INDEX roles_name_ci_unique ON roles (lower(name));

CREATE TABLE user_group_memberships (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    group_id uuid NOT NULL REFERENCES groups(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz
);
CREATE UNIQUE INDEX user_group_memberships_active_unique
    ON user_group_memberships (user_id, group_id) WHERE ended_at IS NULL;

CREATE TABLE user_role_assignments (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz
);
CREATE UNIQUE INDEX user_role_assignments_active_unique
    ON user_role_assignments (user_id, role_id) WHERE ended_at IS NULL;

CREATE TABLE group_grants (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    source_group_id uuid NOT NULL REFERENCES groups(id),
    granted_group_id uuid NOT NULL REFERENCES groups(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz,
    CHECK (source_group_id <> granted_group_id)
);
CREATE UNIQUE INDEX group_grants_active_unique
    ON group_grants (source_group_id, granted_group_id) WHERE ended_at IS NULL;

CREATE TABLE role_grants (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    source_role_id uuid NOT NULL REFERENCES roles(id),
    granted_role_id uuid NOT NULL REFERENCES roles(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz,
    CHECK (source_role_id <> granted_role_id)
);
CREATE UNIQUE INDEX role_grants_active_unique
    ON role_grants (source_role_id, granted_role_id) WHERE ended_at IS NULL;

CREATE TABLE role_group_grants (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    source_role_id uuid NOT NULL REFERENCES roles(id),
    granted_group_id uuid NOT NULL REFERENCES groups(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz
);
CREATE UNIQUE INDEX role_group_grants_active_unique
    ON role_group_grants (source_role_id, granted_group_id) WHERE ended_at IS NULL;

-- +goose Down
DROP TABLE role_group_grants;
DROP TABLE role_grants;
DROP TABLE group_grants;
DROP TABLE user_role_assignments;
DROP TABLE user_group_memberships;
DROP TABLE roles;
DROP TABLE groups;
DROP TABLE users;
