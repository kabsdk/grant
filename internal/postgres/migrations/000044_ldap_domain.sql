-- +goose Up
-- Built-in domains are the root and ldap. ldap holds only g_ldap_reader,
-- whose members may read the whole directory except password hashes. The
-- directory's access rule for it is installed with the directory; Grant
-- never writes access rules.
ALTER TABLE domains ADD COLUMN builtin boolean NOT NULL DEFAULT false;
-- A protected group keeps its name, domain and settings; members change as
-- usual.
ALTER TABLE groups ADD COLUMN protected boolean NOT NULL DEFAULT false;

UPDATE domains SET builtin = true WHERE path = '';
INSERT INTO domains (parent_id, name, path, display_name, description, builtin)
SELECT id, 'ldap', 'ldap', 'LDAP', 'Built in. Who may read the directory.', true
FROM domains WHERE path = ''
ON CONFLICT (path) DO UPDATE SET builtin = true;

-- An existing g_ldap_reader keeps its GID and members and moves into ldap.
UPDATE groups SET domain_id = (SELECT id FROM domains WHERE path = 'ldap'),
    protected = true, status = 'active', requestable = false, direct_add = true,
    revision = revision + 1, updated_at = transaction_timestamp()
WHERE name = 'g_ldap_reader';
-- Otherwise it gets the first free GID from 2001, next to g_iam_user's 2000
-- and below the range Grant allocates from.
INSERT INTO groups (name, domain_id, display_name, description, gid_number, protected, requestable, direct_add)
SELECT 'g_ldap_reader', ldap.id, 'LDAP readers', 'Read the whole directory, except password hashes.',
    (SELECT gid FROM generate_series(2001, 2999) gid
     WHERE gid NOT IN (SELECT gid_number FROM groups) ORDER BY gid LIMIT 1),
    true, false, true
FROM domains ldap
WHERE ldap.path = 'ldap' AND NOT EXISTS (SELECT 1 FROM groups WHERE name = 'g_ldap_reader');

-- +goose Down
ALTER TABLE groups DROP COLUMN protected;
ALTER TABLE domains DROP COLUMN builtin;
