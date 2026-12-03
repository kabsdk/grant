-- +goose Up
-- A browser session remembers how its user proved their identity. Startup can
-- then revoke sessions from a previously selected sign-in method without
-- taking away the administrator's break-glass sessions.
ALTER TABLE web_sessions
    ADD COLUMN credential_type text NOT NULL DEFAULT 'builtin_password'
        CHECK (credential_type IN ('builtin_password', 'ldap_password', 'oidc'));

-- OIDC accounts are linked by the only stable identifier defined by OpenID
-- Connect: issuer plus subject. Both values are present or neither is.
ALTER TABLE users
    ADD COLUMN oidc_issuer text,
    ADD COLUMN oidc_subject text,
    ADD CONSTRAINT users_oidc_identity_complete CHECK (
        (oidc_issuer IS NULL AND oidc_subject IS NULL) OR
        (oidc_issuer <> '' AND oidc_subject <> ''));
CREATE UNIQUE INDEX users_oidc_identity_unique
    ON users (oidc_issuer, oidc_subject) WHERE oidc_issuer IS NOT NULL;

-- Only a digest of the public state value is stored. Nonces and PKCE
-- verifiers are short-lived secrets, consumed atomically by the callback.
CREATE TABLE oidc_sign_in_attempts (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    nonce text NOT NULL CHECK (nonce <> ''),
    pkce_verifier text NOT NULL CHECK (pkce_verifier <> ''),
    next_path text NOT NULL CHECK (next_path LIKE '/%'),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);
CREATE INDEX oidc_sign_in_attempts_expiry_idx ON oidc_sign_in_attempts (expires_at);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_credential_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_credential_type_check
    CHECK (credential_type IN ('api_token', 'web_session', 'builtin_password',
        'ldap_password', 'oidc', 'cli'));

-- Built-in passwords are recovery credentials and belong only to the
-- administrator. Revoke the affected sessions before deleting old hashes.
UPDATE web_sessions session
SET revoked_at = transaction_timestamp()
FROM users user_account
WHERE session.user_id = user_account.id
  AND user_account.username <> 'administrator'
  AND session.revoked_at IS NULL;
DELETE FROM password_credentials credential
USING users user_account
WHERE credential.user_id = user_account.id
  AND user_account.username <> 'administrator';

-- +goose Down
DROP TABLE oidc_sign_in_attempts;
DROP INDEX users_oidc_identity_unique;
ALTER TABLE users DROP CONSTRAINT users_oidc_identity_complete;
ALTER TABLE users DROP COLUMN oidc_issuer, DROP COLUMN oidc_subject;
ALTER TABLE web_sessions DROP COLUMN credential_type;
ALTER TABLE audit_events DROP CONSTRAINT audit_events_credential_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_credential_type_check
    CHECK (credential_type IN ('api_token', 'web_session', 'builtin_password', 'cli'));
