-- +goose Up
ALTER TABLE audit_events DROP CONSTRAINT audit_events_source_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_source_check
    CHECK (source IN ('api','ui','cli','system','unknown','account'));
ALTER TABLE audit_events DROP CONSTRAINT audit_events_credential_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_credential_type_check
    CHECK (credential_type IN ('api_token','web_session','builtin_password','ldap_password','oidc','cli','account_session'));

-- Fixed-window admission counters survive portal/core restarts. Only hashed
-- network addresses/identifiers are retained; no password or bearer material.
CREATE TABLE account_admission_buckets (
    scope text NOT NULL CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip')),
    key_hash bytea NOT NULL CHECK (octet_length(key_hash)=32),
    window_started_at timestamptz NOT NULL,
    attempts integer NOT NULL CHECK (attempts>0),
    PRIMARY KEY (scope,key_hash)
);
CREATE INDEX account_admission_expiry ON account_admission_buckets(window_started_at);

-- +goose Down
-- Application rollback retains additive state and audited account history.
-- Migration down is deliberately refused after any account audit activity.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM audit_events WHERE source='account' OR credential_type='account_session') THEN
        RAISE EXCEPTION 'retain account audit schema when rolling back the application';
    END IF;
END $$;
-- +goose StatementEnd
DROP TABLE account_admission_buckets;
ALTER TABLE audit_events DROP CONSTRAINT audit_events_source_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_source_check
    CHECK (source IN ('api','ui','cli','system','unknown'));
ALTER TABLE audit_events DROP CONSTRAINT audit_events_credential_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_credential_type_check
    CHECK (credential_type IN ('api_token','web_session','builtin_password','ldap_password','oidc','cli'));
