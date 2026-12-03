-- +goose Up
CREATE TABLE domains (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    parent_id uuid REFERENCES domains(id),
    name text NOT NULL,
    path text NOT NULL,
    display_name text NOT NULL CHECK (btrim(display_name) <> ''),
    description text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    CHECK (
        (parent_id IS NULL AND name = '' AND path = '') OR
        (parent_id IS NOT NULL AND name ~ '^d_[a-z0-9][a-z0-9._-]{0,60}$'
            AND path ~ '^d_[a-z0-9][a-z0-9._-]{0,60}(/d_[a-z0-9][a-z0-9._-]{0,60}){0,4}$')
    )
);
CREATE UNIQUE INDEX domains_one_root ON domains ((parent_id IS NULL)) WHERE parent_id IS NULL;
CREATE UNIQUE INDEX domains_path_unique ON domains (path);
CREATE UNIQUE INDEX domains_name_per_parent ON domains (parent_id, lower(name)) WHERE parent_id IS NOT NULL;

INSERT INTO domains(id,parent_id,name,path,display_name,description)
VALUES('00000000-0000-7000-8000-000000000000',NULL,'','','Root','Central IAM governance');

ALTER TABLE roles
    ADD COLUMN domain_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000000' REFERENCES domains(id),
    ADD COLUMN local_name text GENERATED ALWAYS AS (regexp_replace(name, '^.*/', '')) STORED,
    ADD COLUMN owner_of_domain_id uuid UNIQUE REFERENCES domains(id);
ALTER TABLE groups
    ADD COLUMN domain_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000000' REFERENCES domains(id),
    ADD COLUMN local_name text GENERATED ALWAYS AS (regexp_replace(name, '^.*/', '')) STORED,
    ADD COLUMN system_name text;
ALTER TABLE policies
    ADD COLUMN domain_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000000' REFERENCES domains(id),
    ADD COLUMN local_name text GENERATED ALWAYS AS (regexp_replace(name, '^.*/', '')) STORED,
    ADD COLUMN owner_of_domain_id uuid UNIQUE REFERENCES domains(id);

UPDATE groups SET system_name = name;
ALTER TABLE groups ALTER COLUMN system_name SET NOT NULL;

ALTER TABLE roles DROP CONSTRAINT roles_name_prefix_check;
ALTER TABLE groups DROP CONSTRAINT groups_name_prefix_check;
ALTER TABLE policies DROP CONSTRAINT policies_name_prefix_check;
ALTER TABLE roles ADD CONSTRAINT roles_path_prefix_check
    CHECK (name ~ '^(d_[a-z0-9][a-z0-9._-]{0,60}/){0,5}r_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE groups ADD CONSTRAINT groups_path_prefix_check
    CHECK (name ~ '^(d_[a-z0-9][a-z0-9._-]{0,60}/){0,5}g_[a-z0-9][a-z0-9._-]{0,60}$'
        AND system_name ~ '^g_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE policies ADD CONSTRAINT policies_path_prefix_check
    CHECK (name ~ '^(d_[a-z0-9][a-z0-9._-]{0,60}/){0,5}p_[a-z0-9][a-z0-9._-]{0,60}$');

CREATE UNIQUE INDEX roles_local_name_per_domain ON roles (domain_id, lower(local_name));
CREATE UNIQUE INDEX groups_local_name_per_domain ON groups (domain_id, lower(local_name));
CREATE UNIQUE INDEX policies_local_name_per_domain ON policies (domain_id, lower(local_name));
CREATE UNIQUE INDEX groups_system_name_unique ON groups (lower(system_name));

ALTER TABLE roles ADD CONSTRAINT roles_owner_domain_matches
    CHECK (owner_of_domain_id IS NULL OR owner_of_domain_id = domain_id);
ALTER TABLE policies ADD CONSTRAINT policies_owner_domain_matches
    CHECK (owner_of_domain_id IS NULL OR owner_of_domain_id = domain_id);

-- This is a one-time schema backfill. The normal trigger continues to reject
-- every application UPDATE of the protected system role.
ALTER TABLE roles DISABLE TRIGGER roles_protect_system;
UPDATE roles SET owner_of_domain_id='00000000-0000-7000-8000-000000000000'
WHERE name='r_iam_admin';
ALTER TABLE roles ENABLE TRIGGER roles_protect_system;
UPDATE policies SET owner_of_domain_id='00000000-0000-7000-8000-000000000000'
WHERE name='p_iam_admin_assignment';

ALTER TABLE audit_event_entities DROP CONSTRAINT audit_event_entities_entity_type_check;
ALTER TABLE audit_event_entities ADD CONSTRAINT audit_event_entities_entity_type_check
    CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'access_request', 'domain'));

-- +goose Down
ALTER TABLE audit_event_entities DROP CONSTRAINT audit_event_entities_entity_type_check;
ALTER TABLE audit_event_entities ADD CONSTRAINT audit_event_entities_entity_type_check
    CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'access_request'));

DROP INDEX groups_system_name_unique;
DROP INDEX policies_local_name_per_domain;
DROP INDEX groups_local_name_per_domain;
DROP INDEX roles_local_name_per_domain;
ALTER TABLE policies DROP CONSTRAINT policies_owner_domain_matches;
ALTER TABLE roles DROP CONSTRAINT roles_owner_domain_matches;
ALTER TABLE policies DROP CONSTRAINT policies_path_prefix_check;
ALTER TABLE groups DROP CONSTRAINT groups_path_prefix_check;
ALTER TABLE roles DROP CONSTRAINT roles_path_prefix_check;
ALTER TABLE policies ADD CONSTRAINT policies_name_prefix_check
    CHECK (name ~ '^p_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE groups ADD CONSTRAINT groups_name_prefix_check
    CHECK (name ~ '^g_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE roles ADD CONSTRAINT roles_name_prefix_check
    CHECK (name ~ '^r_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE policies DROP COLUMN owner_of_domain_id, DROP COLUMN local_name, DROP COLUMN domain_id;
ALTER TABLE groups DROP COLUMN system_name, DROP COLUMN local_name, DROP COLUMN domain_id;
ALTER TABLE roles DROP COLUMN owner_of_domain_id, DROP COLUMN local_name, DROP COLUMN domain_id;
DROP TABLE domains;
