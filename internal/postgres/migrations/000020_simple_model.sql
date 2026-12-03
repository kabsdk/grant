-- +goose Up
-- The model described in documentation/how-grant-works.md:
--
-- * Domains are folders with plain names and a list of owners. Owners can do
--   everything in their domain and below it.
-- * Groups and roles have flat names, unique everywhere. A group's LDAP name
--   is its name.
-- * Every group and role can be requested; its request settings say how many
--   approvals it needs and whether owners may add people directly.
-- * Delegations share part of an owner's job with the holders of a role.
-- * Every user has the built-in role r_iam_user, which gives g_iam_user.
--
-- Assignment and permission policies, approval steps, owner roles,
-- r_iam_admin, roles inside roles, and grant requests are gone. Their data is
-- converted where it maps onto the new model.

-- Refuse to merge names that only differed by their domain path.
-- +goose StatementBegin
DO $$
DECLARE
    clash text;
BEGIN
    SELECT string_agg(flat, ', ') INTO clash FROM (
        SELECT regexp_replace(name, '^.*/', '') AS flat FROM groups GROUP BY 1 HAVING count(*) > 1) duplicates;
    IF clash IS NOT NULL THEN
        RAISE EXCEPTION 'these group names exist in several domains: %. Rename them before upgrading.', clash;
    END IF;
    SELECT string_agg(flat, ', ') INTO clash FROM (
        SELECT regexp_replace(name, '^.*/', '') AS flat FROM roles
        WHERE owner_of_domain_id IS NULL AND NOT is_system GROUP BY 1 HAVING count(*) > 1) duplicates;
    IF clash IS NOT NULL THEN
        RAISE EXCEPTION 'these role names exist in several domains: %. Rename them before upgrading.', clash;
    END IF;
    SELECT string_agg(name, ', ') INTO clash FROM groups WHERE length(regexp_replace(name, '^.*/', '')) > 32;
    IF clash IS NOT NULL THEN
        RAISE EXCEPTION 'these group names are longer than the Linux limit of 32 characters: %', clash;
    END IF;
END;
$$;
-- +goose StatementEnd

-- Protections for concepts that no longer exist.
DROP TRIGGER roles_protect_domain_owner ON roles;
DROP FUNCTION grant_protect_domain_owner_role();
DROP TRIGGER roles_protect_system ON roles;
DROP FUNCTION grant_protect_system_role();
DROP TRIGGER user_role_assignments_protect_break_glass ON user_role_assignments;
DROP FUNCTION grant_protect_break_glass_assignment();

-- Domains: plain names; the path is shown for orientation.
ALTER TABLE domains DROP CONSTRAINT domains_check;
UPDATE domains SET name = regexp_replace(name, '^d_', ''), path = regexp_replace(path, '(^|/)d_', '\1', 'g')
WHERE parent_id IS NOT NULL;
ALTER TABLE domains ADD CONSTRAINT domains_name_shape CHECK (
    (parent_id IS NULL AND name = '' AND path = '') OR
    (parent_id IS NOT NULL AND name ~ '^[a-z0-9][a-z0-9._-]{0,62}$'
        AND path ~ '^[a-z0-9][a-z0-9._-]{0,62}(/[a-z0-9][a-z0-9._-]{0,62}){0,4}$'));

-- Owners: a list on each domain, taken from today's owner roles, of which
-- r_iam_admin is the root's. The break-glass account always owns the root.
CREATE TABLE domain_owners (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    domain_id uuid NOT NULL REFERENCES domains(id),
    user_id uuid NOT NULL REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz
);
CREATE UNIQUE INDEX domain_owners_active_unique ON domain_owners (domain_id, user_id) WHERE ended_at IS NULL;
CREATE INDEX domain_owners_user_idx ON domain_owners (user_id) WHERE ended_at IS NULL;
INSERT INTO domain_owners (domain_id, user_id)
SELECT DISTINCT role.owner_of_domain_id, assignment.user_id
FROM roles role
JOIN user_role_assignments assignment ON assignment.role_id = role.id AND assignment.ended_at IS NULL
WHERE role.owner_of_domain_id IS NOT NULL;
INSERT INTO domain_owners (domain_id, user_id)
SELECT '00000000-0000-7000-8000-000000000000', id FROM users WHERE is_break_glass
ON CONFLICT (domain_id, user_id) WHERE ended_at IS NULL DO NOTHING;

-- +goose StatementBegin
CREATE FUNCTION grant_keep_break_glass_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.domain_id = '00000000-0000-7000-8000-000000000000'
       AND EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id AND is_break_glass) THEN
        RAISE EXCEPTION 'the break-glass administrator always owns the root domain'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER domain_owners_keep_break_glass BEFORE UPDATE OR DELETE ON domain_owners
    FOR EACH ROW EXECUTE FUNCTION grant_keep_break_glass_owner();

-- Request settings on every group and role.
ALTER TABLE groups
    ADD COLUMN requestable boolean NOT NULL DEFAULT true,
    ADD COLUMN approvals_required integer NOT NULL DEFAULT 1 CHECK (approvals_required BETWEEN 1 AND 5),
    ADD COLUMN direct_add boolean NOT NULL DEFAULT true,
    ADD COLUMN builtin boolean NOT NULL DEFAULT false;
ALTER TABLE roles
    ADD COLUMN requestable boolean NOT NULL DEFAULT true,
    ADD COLUMN approvals_required integer NOT NULL DEFAULT 1 CHECK (approvals_required BETWEEN 1 AND 5),
    ADD COLUMN direct_add boolean NOT NULL DEFAULT true,
    ADD COLUMN builtin boolean NOT NULL DEFAULT false;

-- Delegations: part of an owner's job, given to the holders of a role.
CREATE TABLE delegations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    domain_id uuid NOT NULL REFERENCES domains(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    actions text[] NOT NULL CHECK (cardinality(actions) > 0 AND actions <@ ARRAY[
        'manage_users', 'manage_members', 'approve_requests', 'manage_catalog', 'manage_domains']::text[]),
    description text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    ended_at timestamptz
);
CREATE INDEX delegations_role_idx ON delegations (role_id) WHERE ended_at IS NULL;
CREATE INDEX delegations_domain_idx ON delegations (domain_id) WHERE ended_at IS NULL;
-- Without targets a delegation covers its whole domain and everything below.
CREATE TABLE delegation_targets (
    delegation_id uuid NOT NULL REFERENCES delegations(id),
    group_id uuid REFERENCES groups(id),
    role_id uuid REFERENCES roles(id),
    CHECK ((group_id IS NOT NULL)::integer + (role_id IS NOT NULL)::integer = 1),
    UNIQUE NULLS NOT DISTINCT (delegation_id, group_id, role_id)
);

-- Convert custom permission policies, and the approvers of assignment
-- policies, into delegations. Built-in policies belonged to owner roles,
-- which are now owner lists.
CREATE TEMPORARY TABLE converted_delegations ON COMMIT DROP AS
SELECT uuidv7() AS id, policy.domain_id, grantee.role_id, version.id AS version_id, 'permission' AS source,
    ARRAY(SELECT allowed.action FROM permission_policy_actions allowed
          WHERE allowed.policy_version_id = version.id
            AND allowed.action IN ('manage_users', 'manage_members', 'manage_catalog', 'manage_domains')
          ORDER BY allowed.action) AS actions,
    policy.display_name AS description
FROM policies policy
JOIN policy_versions version ON version.id = policy.active_version_id
JOIN permission_policy_roles grantee ON grantee.policy_version_id = version.id
WHERE policy.type = 'permission' AND policy.status = 'active' AND policy.owner_of_domain_id IS NULL
UNION ALL
SELECT uuidv7(), policy.domain_id, approver.role_id, version.id, 'assignment',
    ARRAY['approve_requests'], 'Approvers from ' || policy.display_name
FROM policies policy
JOIN policy_versions version ON version.id = policy.active_version_id
JOIN (SELECT DISTINCT step.policy_version_id, eligible.role_id
      FROM approval_steps step JOIN approval_step_roles eligible ON eligible.approval_step_id = step.id) approver
    ON approver.policy_version_id = version.id
JOIN roles role ON role.id = approver.role_id AND role.owner_of_domain_id IS NULL AND NOT role.is_system
WHERE policy.type = 'assignment' AND policy.status = 'active' AND policy.owner_of_domain_id IS NULL;

INSERT INTO delegations (id, domain_id, role_id, actions, description)
SELECT id, domain_id, role_id, actions, description FROM converted_delegations WHERE cardinality(actions) > 0;
INSERT INTO delegation_targets (delegation_id, group_id, role_id)
SELECT converted.id, target.group_id, target.role_id
FROM converted_delegations converted
JOIN permission_policy_targets target ON target.policy_version_id = converted.version_id
WHERE converted.source = 'permission' AND cardinality(converted.actions) > 0
UNION ALL
SELECT converted.id, target.group_id, target.role_id
FROM converted_delegations converted
JOIN assignment_policy_targets target ON target.policy_version_id = converted.version_id
WHERE converted.source = 'assignment';

-- Targets an assignment policy governed keep their rules: they still need
-- every approval step's approvals, and nobody adds people directly.
UPDATE groups SET direct_add = false, approvals_required = LEAST(5, GREATEST(1, steps.total))
FROM (SELECT target.group_id, COALESCE(sum(step.approvals_required), 1) AS total
      FROM policies policy
      JOIN assignment_policy_targets target ON target.policy_version_id = policy.active_version_id
      LEFT JOIN approval_steps step ON step.policy_version_id = policy.active_version_id
      WHERE policy.type = 'assignment' AND policy.status = 'active' AND target.group_id IS NOT NULL
      GROUP BY target.group_id) steps
WHERE groups.id = steps.group_id;
UPDATE roles SET direct_add = false, approvals_required = LEAST(5, GREATEST(1, steps.total))
FROM (SELECT target.role_id, COALESCE(sum(step.approvals_required), 1) AS total
      FROM policies policy
      JOIN assignment_policy_targets target ON target.policy_version_id = policy.active_version_id
      LEFT JOIN approval_steps step ON step.policy_version_id = policy.active_version_id
      WHERE policy.type = 'assignment' AND policy.status = 'active' AND target.role_id IS NOT NULL
      GROUP BY target.role_id) steps
WHERE roles.id = steps.role_id;

-- Access requests no longer point at a policy; each keeps the number of
-- approvals it needed. Grant requests are gone.
ALTER TABLE access_requests ADD COLUMN approvals_required integer NOT NULL DEFAULT 1
    CHECK (approvals_required BETWEEN 1 AND 5);
UPDATE access_requests SET approvals_required = LEAST(5, GREATEST(1, (
    SELECT COALESCE(sum(step.approvals_required), 1) FROM approval_steps step
    WHERE step.policy_version_id = access_requests.policy_version_id)));
UPDATE group_grants SET access_request_id = NULL
WHERE access_request_id IN (SELECT id FROM access_requests WHERE kind = 'grant');
UPDATE role_group_grants SET access_request_id = NULL
WHERE access_request_id IN (SELECT id FROM access_requests WHERE kind = 'grant');
UPDATE role_grants SET access_request_id = NULL
WHERE access_request_id IN (SELECT id FROM access_requests WHERE kind = 'grant');
DELETE FROM approval_decisions WHERE access_request_id IN (SELECT id FROM access_requests WHERE kind = 'grant');
DELETE FROM access_requests WHERE kind = 'grant';
ALTER TABLE access_requests
    DROP CONSTRAINT access_requests_kind_shape,
    DROP COLUMN kind, DROP COLUMN source_role_id, DROP COLUMN source_group_id, DROP COLUMN policy_version_id,
    ALTER COLUMN subject_user_id SET NOT NULL;
-- At most one pending request per person and group or role.
CREATE UNIQUE INDEX access_requests_one_pending_unique
    ON access_requests (subject_user_id, COALESCE(target_role_id, target_group_id)) WHERE status = 'pending';
-- One person gives at most one decision per request.
DELETE FROM approval_decisions duplicate USING approval_decisions kept
WHERE duplicate.access_request_id = kept.access_request_id AND duplicate.approver_user_id = kept.approver_user_id
  AND duplicate.id > kept.id;
ALTER TABLE approval_decisions DROP COLUMN approval_step_id;
ALTER TABLE approval_decisions ADD CONSTRAINT approval_decisions_one_per_approver UNIQUE (access_request_id, approver_user_id);

-- Roles inside roles: each role now gives directly the groups it used to
-- reach through other roles.
WITH RECURSIVE reach(source_role_id, role_id) AS (
    SELECT source_role_id, granted_role_id FROM role_grants WHERE ended_at IS NULL
    UNION
    SELECT reach.source_role_id, edge.granted_role_id
    FROM reach JOIN role_grants edge ON edge.source_role_id = reach.role_id AND edge.ended_at IS NULL
)
INSERT INTO role_group_grants (source_role_id, granted_group_id)
SELECT DISTINCT reach.source_role_id, given.granted_group_id
FROM reach JOIN role_group_grants given ON given.source_role_id = reach.role_id AND given.ended_at IS NULL
WHERE NOT EXISTS (SELECT 1 FROM role_group_grants existing
    WHERE existing.source_role_id = reach.source_role_id AND existing.granted_group_id = given.granted_group_id
      AND existing.ended_at IS NULL);
DROP TABLE role_grants;

-- Owner roles and r_iam_admin are replaced by owner lists: retire them under
-- names that can't clash, and end their assignments.
UPDATE user_role_assignments SET ended_at = transaction_timestamp()
WHERE ended_at IS NULL AND role_id IN (SELECT id FROM roles WHERE owner_of_domain_id IS NOT NULL OR is_system);
ALTER TABLE roles DROP CONSTRAINT roles_path_prefix_check, DROP CONSTRAINT roles_owner_domain_matches;
DROP INDEX roles_local_name_per_domain;
UPDATE roles SET name = 'r_legacy_' || substr(replace(id::text, '-', ''), 21, 12), status = 'retired',
    description = 'Was ' || name || ', replaced by domain owners. ' || description, requestable = false,
    updated_at = transaction_timestamp(), revision = revision + 1
WHERE owner_of_domain_id IS NOT NULL OR is_system;
UPDATE roles SET name = regexp_replace(name, '^.*/', '') WHERE name LIKE '%/%';
ALTER TABLE roles DROP COLUMN local_name, DROP COLUMN owner_of_domain_id, DROP COLUMN is_system;
ALTER TABLE roles ADD CONSTRAINT roles_name_shape CHECK (name ~ '^r_[a-z0-9][a-z0-9._-]{0,60}$');

-- Groups: flat names; the LDAP name is the name.
ALTER TABLE groups DROP CONSTRAINT groups_path_prefix_check;
DROP INDEX groups_local_name_per_domain;
DROP INDEX groups_system_name_unique;
UPDATE groups SET name = regexp_replace(name, '^.*/', '') WHERE name LIKE '%/%';
ALTER TABLE groups DROP COLUMN local_name, DROP COLUMN system_name;
ALTER TABLE groups ADD CONSTRAINT groups_name_shape CHECK (name ~ '^g_[a-z0-9][a-z0-9._-]{0,29}$');

-- Policies are gone.
DROP TABLE permission_policy_targets, permission_policy_actions, permission_policy_roles,
    approval_step_roles, approval_steps, assignment_policy_on_behalf_roles, assignment_policy_targets;
ALTER TABLE policies DROP CONSTRAINT policies_active_version_fk;
DROP TABLE policy_versions;
DROP TABLE policies;

-- Everyone's group: g_directory_member becomes g_iam_user, keeping its GID;
-- otherwise g_iam_user is created with GID 2000. r_iam_user gives it.
UPDATE groups SET name = 'g_iam_user' WHERE name = 'g_directory_member'
    AND NOT EXISTS (SELECT 1 FROM groups WHERE name = 'g_iam_user');
INSERT INTO groups (name, display_name, description, gid_number, domain_id)
SELECT 'g_iam_user', 'IAM users', 'Every active user; everyone''s primary Linux group',
    CASE WHEN EXISTS (SELECT 1 FROM groups WHERE gid_number = 2000)
        THEN (SELECT last_value + 1 FROM posix_id_counters WHERE kind = 'gid') ELSE 2000 END,
    '00000000-0000-7000-8000-000000000000'
WHERE NOT EXISTS (SELECT 1 FROM groups WHERE name = 'g_iam_user');
UPDATE posix_id_counters SET last_value = GREATEST(last_value, (SELECT gid_number FROM groups WHERE name = 'g_iam_user'))
WHERE kind = 'gid';
UPDATE groups SET builtin = true, requestable = false, status = 'active' WHERE name = 'g_iam_user';
INSERT INTO roles (name, display_name, description, domain_id)
SELECT 'r_iam_user', 'IAM user', 'Every user has this role automatically', '00000000-0000-7000-8000-000000000000'
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'r_iam_user');
UPDATE roles SET builtin = true, requestable = false, status = 'active' WHERE name = 'r_iam_user';
INSERT INTO role_group_grants (source_role_id, granted_group_id)
SELECT role.id, grp.id FROM roles role, groups grp
WHERE role.name = 'r_iam_user' AND grp.name = 'g_iam_user'
  AND NOT EXISTS (SELECT 1 FROM role_group_grants existing
      WHERE existing.source_role_id = role.id AND existing.granted_group_id = grp.id AND existing.ended_at IS NULL);

-- Everyone has the built-ins automatically, so direct links to them end. A
-- group that g_iam_user was nested in is given by r_iam_user instead.
INSERT INTO role_group_grants (source_role_id, granted_group_id)
SELECT DISTINCT role.id, edge.granted_group_id FROM group_grants edge
JOIN groups grp ON grp.id = edge.source_group_id AND grp.name = 'g_iam_user'
JOIN roles role ON role.name = 'r_iam_user'
WHERE edge.ended_at IS NULL AND NOT EXISTS (SELECT 1 FROM role_group_grants existing
    WHERE existing.source_role_id = role.id AND existing.granted_group_id = edge.granted_group_id AND existing.ended_at IS NULL);
UPDATE group_grants SET ended_at = transaction_timestamp() WHERE ended_at IS NULL
  AND (source_group_id IN (SELECT id FROM groups WHERE builtin) OR granted_group_id IN (SELECT id FROM groups WHERE builtin));
UPDATE user_group_memberships SET ended_at = transaction_timestamp() WHERE ended_at IS NULL
  AND group_id IN (SELECT id FROM groups WHERE builtin);
UPDATE user_role_assignments SET ended_at = transaction_timestamp() WHERE ended_at IS NULL
  AND role_id IN (SELECT id FROM roles WHERE builtin);

-- role_holders is who holds which role: active assignments, plus r_iam_user,
-- which every user except the break-glass administrator holds. Statuses are
-- left to the reader.
CREATE VIEW role_holders AS
SELECT assignment.user_id, assignment.role_id, false AS automatic
FROM user_role_assignments assignment WHERE assignment.ended_at IS NULL
UNION ALL
SELECT member.id, role.id, true
FROM users member JOIN roles role ON role.builtin AND role.name = 'r_iam_user'
WHERE NOT member.is_break_glass;

ALTER TABLE audit_event_entities DROP CONSTRAINT audit_event_entities_entity_type_check;
ALTER TABLE audit_event_entities ADD CONSTRAINT audit_event_entities_entity_type_check
    CHECK (entity_type IN ('user', 'group', 'role', 'policy', 'delegation', 'access_request', 'domain'));

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'downgrading below version 20 is not supported';
END $$;
-- +goose StatementEnd
