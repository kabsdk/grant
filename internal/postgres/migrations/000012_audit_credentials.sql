-- +goose Up
-- Record which credential authenticated each audited change. An action taken
-- with an API token that someone else issued can then be traced to the token
-- and to the person who issued it. Only identifiers are stored, never secrets.
-- Rows written before this migration keep NULL: the credential is unknown.
ALTER TABLE audit_events
    ADD COLUMN credential_type text
        CHECK (credential_type IN ('api_token', 'web_session', 'builtin_password', 'cli')),
    ADD COLUMN credential_id uuid;

ALTER TABLE api_tokens ADD COLUMN issued_by_user_id uuid REFERENCES users(id);

-- +goose Down
ALTER TABLE api_tokens DROP COLUMN issued_by_user_id;
ALTER TABLE audit_events DROP COLUMN credential_id, DROP COLUMN credential_type;
