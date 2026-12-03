-- +goose Up
-- Every right comes from a policy. An assignment policy says how a user gets
-- a group or role: who may request it and who approves. A permission policy
-- says which roles may administer what: everything in the policy's domain and
-- below it, or only the groups and roles the policy lists. A domain's owners
-- and the IAM administrators have no implicit rights; each holds an ordinary,
-- visible permission policy that is created with the domain.
ALTER TABLE policies DROP CONSTRAINT policies_type_check;
ALTER TABLE policies ADD CONSTRAINT policies_type_check CHECK (type IN ('assignment', 'permission'));
-- A domain has at most one built-in policy of each type.
ALTER TABLE policies DROP CONSTRAINT policies_owner_of_domain_id_key;
ALTER TABLE policies ADD CONSTRAINT policies_one_builtin_per_type UNIQUE (owner_of_domain_id, type);

CREATE TABLE permission_policy_roles (
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    role_id uuid NOT NULL REFERENCES roles(id),
    PRIMARY KEY (policy_version_id, role_id)
);
CREATE INDEX permission_policy_roles_role_idx ON permission_policy_roles (role_id);

CREATE TABLE permission_policy_actions (
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    action text NOT NULL CHECK (action IN ('manage_users', 'manage_members', 'manage_catalog',
        'manage_policies', 'manage_domains', 'administer_system')),
    PRIMARY KEY (policy_version_id, action)
);

-- Without targets a permission policy covers its whole domain subtree.
CREATE TABLE permission_policy_targets (
    policy_version_id uuid NOT NULL REFERENCES policy_versions(id),
    role_id uuid REFERENCES roles(id),
    group_id uuid REFERENCES groups(id),
    CHECK ((role_id IS NOT NULL)::integer + (group_id IS NOT NULL)::integer = 1),
    UNIQUE NULLS NOT DISTINCT (policy_version_id, role_id, group_id)
);

-- Users belong to a domain, so the domain's administrators can onboard and
-- manage them.
ALTER TABLE users ADD COLUMN domain_id uuid NOT NULL
    DEFAULT '00000000-0000-7000-8000-000000000000' REFERENCES domains(id);
CREATE INDEX users_domain_idx ON users (domain_id);

-- Give every existing owner role its built-in permission policy. The root
-- domain's owner role is r_iam_admin, the only one with administer_system.
CREATE TEMPORARY TABLE builtin_permissions ON COMMIT DROP AS
SELECT role.id AS role_id, domain.id AS domain_id, domain.path,
       uuidv7() AS policy_id, uuidv7() AS version_id
FROM roles role JOIN domains domain ON domain.id = role.owner_of_domain_id
WHERE role.status = 'active' AND domain.status = 'active';

INSERT INTO policies (id, name, display_name, description, type, domain_id, owner_of_domain_id)
SELECT policy_id,
       CASE WHEN path = '' THEN 'p_iam_admin_permissions' ELSE path || '/p_domain_owner_permissions' END,
       CASE WHEN path = '' THEN 'IAM administrator permissions' ELSE 'Domain owner permissions' END,
       CASE WHEN path = '' THEN 'Built-in. IAM administrators may administer everything.'
            ELSE 'Built-in. The domain''s owners may administer ' || path || ' and everything below it.' END,
       'permission', domain_id, domain_id
FROM builtin_permissions;
INSERT INTO policy_versions (id, policy_id, version, status, self_service, reason_required)
SELECT version_id, policy_id, 1, 'active', false, false FROM builtin_permissions;
UPDATE policies SET active_version_id = builtin.version_id
FROM builtin_permissions builtin WHERE policies.id = builtin.policy_id;
INSERT INTO permission_policy_roles (policy_version_id, role_id)
SELECT version_id, role_id FROM builtin_permissions;
INSERT INTO permission_policy_actions (policy_version_id, action)
SELECT builtin.version_id, action.name
FROM builtin_permissions builtin
CROSS JOIN (VALUES ('manage_users'), ('manage_members'), ('manage_catalog'),
    ('manage_policies'), ('manage_domains'), ('administer_system')) AS action(name)
WHERE action.name <> 'administer_system' OR builtin.path = '';

-- +goose Down
ALTER TABLE users DROP COLUMN domain_id;
DROP TABLE permission_policy_targets;
DROP TABLE permission_policy_actions;
DROP TABLE permission_policy_roles;
UPDATE policies SET active_version_id = NULL WHERE type = 'permission';
DELETE FROM policy_versions WHERE policy_id IN (SELECT id FROM policies WHERE type = 'permission');
DELETE FROM policies WHERE type = 'permission';
ALTER TABLE policies DROP CONSTRAINT policies_one_builtin_per_type;
ALTER TABLE policies ADD CONSTRAINT policies_owner_of_domain_id_key UNIQUE (owner_of_domain_id);
ALTER TABLE policies DROP CONSTRAINT policies_type_check;
ALTER TABLE policies ADD CONSTRAINT policies_type_check CHECK (type = 'assignment');
