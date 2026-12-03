-- +goose Up
-- A service is something people use, such as Matrix. It lives in a domain and
-- offers roles that people can request from My account.
CREATE TABLE services (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    domain_id uuid NOT NULL REFERENCES domains(id),
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    description text NOT NULL DEFAULT '',
    url text NOT NULL DEFAULT '' CHECK (url = '' OR url ~ '^https?://[^[:space:]]+$'),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE UNIQUE INDEX services_name_unique ON services (name);

CREATE TABLE service_roles (
    service_id uuid NOT NULL REFERENCES services(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (service_id, role_id)
);
CREATE INDEX service_roles_role ON service_roles (role_id);

ALTER TABLE audit_event_entities DROP CONSTRAINT audit_event_entities_entity_type_check;
ALTER TABLE audit_event_entities ADD CONSTRAINT audit_event_entities_entity_type_check
    CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'delegation', 'access_request', 'domain', 'service'));

-- At most this many own-access requests per person per hour from My account.
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip',
        'oidc_global','oidc_ip','mail_user','recovery_global','recovery_ip','recovery_identifier','service_request'));

-- +goose Down
DELETE FROM account_admission_buckets WHERE scope = 'service_request';
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip',
        'oidc_global','oidc_ip','mail_user','recovery_global','recovery_ip','recovery_identifier'));
DELETE FROM audit_event_entities WHERE entity_type = 'service';
ALTER TABLE audit_event_entities DROP CONSTRAINT audit_event_entities_entity_type_check;
ALTER TABLE audit_event_entities ADD CONSTRAINT audit_event_entities_entity_type_check
    CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'delegation', 'access_request', 'domain'));
DROP TABLE service_roles;
DROP TABLE services;
