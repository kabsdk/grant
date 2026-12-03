-- +goose Up
-- Grant keeps the LDAP passwords of service accounts, encrypted, so the people
-- allowed to can look one up again, and a rebuilt LDAP directory gets the same
-- password back. People's passwords are never kept.
--
-- A service account has at most one current password, the one LDAP has, and
-- at most one pending password, a new one LDAP hasn't got yet. When LDAP gets
-- the pending password it becomes current and the old one is deleted.
-- written_at is empty while LDAP may lack the password: a pending password,
-- or a current one whose LDAP entry is being created again.
--
-- The key is not in the database. key_id says which key encrypted a row, and
-- the encryption is bound to the row and user IDs, so a row can't be copied
-- to another account.
CREATE TABLE service_passwords (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    state text NOT NULL CHECK (state IN ('pending', 'current')),
    key_id text NOT NULL CHECK (key_id ~ '^[0-9a-f]{16}$'),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 16),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    written_at timestamptz,
    CHECK (state = 'current' OR written_at IS NULL),
    UNIQUE (user_id, state)
);

-- +goose StatementBegin
CREATE FUNCTION grant_check_service_password() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND kind = 'service' AND NOT is_break_glass) THEN
            RAISE EXCEPTION 'only service accounts have a password kept by Grant'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.key_id IS DISTINCT FROM OLD.key_id OR NEW.nonce IS DISTINCT FROM OLD.nonce
       OR NEW.ciphertext IS DISTINCT FROM OLD.ciphertext OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'a kept password never changes; make a new one instead'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF OLD.state = 'current' AND NEW.state = 'pending' THEN
        RAISE EXCEPTION 'a current password cannot become pending again'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER service_passwords_check BEFORE INSERT OR UPDATE ON service_passwords
    FOR EACH ROW EXECUTE FUNCTION grant_check_service_password();

-- A new delegable action: see and change service accounts' passwords.
ALTER TABLE delegations DROP CONSTRAINT delegations_actions_check;
ALTER TABLE delegations ADD CONSTRAINT delegations_actions_check CHECK (cardinality(actions) > 0 AND actions <@ ARRAY[
    'manage_users', 'manage_members', 'approve_requests', 'manage_catalog', 'manage_domains',
    'manage_service_passwords']::text[]);

ALTER TABLE ldap_reconciliation_runs
    ADD COLUMN passwords_written integer NOT NULL DEFAULT 0 CHECK (passwords_written >= 0);

-- +goose Down
-- Downgrading deletes every kept password.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM delegations WHERE 'manage_service_passwords' = ANY (actions)) THEN
        RAISE EXCEPTION 'delegations give manage_service_passwords, which the older version does not know';
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE ldap_reconciliation_runs DROP COLUMN passwords_written;
ALTER TABLE delegations DROP CONSTRAINT delegations_actions_check;
ALTER TABLE delegations ADD CONSTRAINT delegations_actions_check CHECK (cardinality(actions) > 0 AND actions <@ ARRAY[
    'manage_users', 'manage_members', 'approve_requests', 'manage_catalog', 'manage_domains']::text[]);
DROP TABLE service_passwords;
DROP FUNCTION grant_check_service_password();
