-- +goose Up
-- Grant is the only allocator of Linux UID and GID numbers, replacing the 389
-- DS DNA plugin. A number is never handed out twice: users and groups are
-- retired rather than deleted, numbers cannot change, and each counter below
-- only moves forward, also past numbers that were imported explicitly.
CREATE TABLE posix_id_counters (
    kind text PRIMARY KEY CHECK (kind IN ('uid', 'gid')),
    last_value integer NOT NULL CHECK (last_value >= 0)
);

ALTER TABLE users
    ADD COLUMN kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'service')),
    ADD COLUMN surname text NOT NULL DEFAULT '',
    ADD COLUMN uid_number integer,
    ADD COLUMN home_directory text NOT NULL DEFAULT '',
    ADD COLUMN login_shell text NOT NULL DEFAULT '/bin/bash';
ALTER TABLE groups ADD COLUMN gid_number integer;

-- Number existing users and groups in creation order. The break-glass
-- account is Grant's own and never becomes a directory account.
UPDATE users SET uid_number = numbered.number, home_directory = '/home/' || users.username
FROM (
    SELECT id, 9999 + row_number() OVER (ORDER BY created_at, id) AS number
    FROM users WHERE NOT is_break_glass
) numbered
WHERE users.id = numbered.id;
UPDATE groups SET gid_number = numbered.number
FROM (SELECT id, 9999 + row_number() OVER (ORDER BY created_at, id) AS number FROM groups) numbered
WHERE groups.id = numbered.id;
INSERT INTO posix_id_counters (kind, last_value)
VALUES ('uid', (SELECT COALESCE(max(uid_number), 0) FROM users)),
       ('gid', (SELECT COALESCE(max(gid_number), 0) FROM groups));

ALTER TABLE users
    ADD CONSTRAINT users_uid_number_range CHECK (uid_number BETWEEN 1000 AND 2147483646 AND uid_number <> 65534),
    ADD CONSTRAINT users_uid_number_unless_break_glass CHECK ((uid_number IS NULL) = is_break_glass),
    ADD CONSTRAINT users_home_directory_absolute CHECK (is_break_glass OR home_directory LIKE '/%'),
    ADD CONSTRAINT users_login_shell_absolute CHECK (login_shell LIKE '/%'),
    ADD CONSTRAINT users_uid_number_unique UNIQUE (uid_number);
ALTER TABLE groups
    ALTER COLUMN gid_number SET NOT NULL,
    ADD CONSTRAINT groups_gid_number_range CHECK (gid_number BETWEEN 1000 AND 2147483646 AND gid_number <> 65534),
    ADD CONSTRAINT groups_gid_number_unique UNIQUE (gid_number);

-- Changing a number would hand someone else's files to the account.
-- +goose StatementBegin
CREATE FUNCTION grant_keep_posix_numbers() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Nested so each table's columns are only read for that table's rows.
    IF TG_TABLE_NAME = 'users' THEN
        IF NEW.uid_number IS DISTINCT FROM OLD.uid_number OR NEW.kind IS DISTINCT FROM OLD.kind THEN
            RAISE EXCEPTION 'a user''s UID number and kind cannot change' USING ERRCODE = 'restrict_violation';
        END IF;
    ELSIF NEW.gid_number IS DISTINCT FROM OLD.gid_number THEN
        RAISE EXCEPTION 'a group''s GID number cannot change' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER users_keep_posix_numbers BEFORE UPDATE OF uid_number, kind ON users
    FOR EACH ROW EXECUTE FUNCTION grant_keep_posix_numbers();
CREATE TRIGGER groups_keep_posix_numbers BEFORE UPDATE OF gid_number ON groups
    FOR EACH ROW EXECUTE FUNCTION grant_keep_posix_numbers();

ALTER TABLE ldap_reconciliation_runs
    ADD COLUMN users_created integer NOT NULL DEFAULT 0 CHECK (users_created >= 0),
    ADD COLUMN users_updated integer NOT NULL DEFAULT 0 CHECK (users_updated >= 0),
    ADD COLUMN users_deleted integer NOT NULL DEFAULT 0 CHECK (users_deleted >= 0),
    ADD COLUMN groups_updated integer NOT NULL DEFAULT 0 CHECK (groups_updated >= 0);

-- +goose Down
ALTER TABLE ldap_reconciliation_runs
    DROP COLUMN users_created, DROP COLUMN users_updated, DROP COLUMN users_deleted, DROP COLUMN groups_updated;
DROP TRIGGER groups_keep_posix_numbers ON groups;
DROP TRIGGER users_keep_posix_numbers ON users;
DROP FUNCTION grant_keep_posix_numbers();
ALTER TABLE groups DROP COLUMN gid_number;
ALTER TABLE users
    DROP COLUMN kind, DROP COLUMN surname, DROP COLUMN uid_number,
    DROP COLUMN home_directory, DROP COLUMN login_shell;
DROP TABLE posix_id_counters;
