-- +goose Up
CREATE TABLE password_credentials (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    password_hash text NOT NULL CHECK (password_hash <> ''),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    changed_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);

CREATE TABLE login_throttles (
    identifier_hash bytea PRIMARY KEY CHECK (octet_length(identifier_hash) = 32),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    last_failed_at timestamptz,
    locked_until timestamptz
);

CREATE TABLE web_sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (idle_expires_at <= absolute_expires_at),
    UNIQUE (token_hash)
);
CREATE INDEX web_sessions_active_lookup_idx
    ON web_sessions (token_hash) WHERE revoked_at IS NULL;
CREATE INDEX web_sessions_user_active_idx
    ON web_sessions (user_id, absolute_expires_at) WHERE revoked_at IS NULL;

-- +goose Down
DROP TABLE web_sessions;
DROP TABLE login_throttles;
DROP TABLE password_credentials;
