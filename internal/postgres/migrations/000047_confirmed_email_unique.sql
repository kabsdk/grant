-- +goose Up
-- A confirmed email address belongs to one person. Typing an address in
-- doesn't take it, so nobody can block its owner by entering it first;
-- confirming it does.
ALTER TABLE account_security_state ADD COLUMN verified_email text;
UPDATE account_security_state s SET verified_email = lower(u.email)
    FROM users u
    WHERE u.id = s.user_id AND u.kind = 'person' AND s.verified_email_version IS NOT NULL;

-- +goose StatementBegin
DO $$
DECLARE
    shared text;
BEGIN
    SELECT string_agg(people, '; ') INTO shared FROM (
        SELECT string_agg(u.username, ', ' ORDER BY u.username) AS people
        FROM account_security_state s JOIN users u ON u.id = s.user_id
        WHERE s.verified_email IS NOT NULL
        GROUP BY s.verified_email HAVING count(*) > 1) duplicates;
    IF shared IS NOT NULL THEN
        RAISE EXCEPTION 'these people confirmed the same email address; give all but one of them another address before upgrading: %', shared;
    END IF;
END;
$$;
-- +goose StatementEnd

ALTER TABLE account_security_state
    ADD CONSTRAINT account_security_state_verified_email_unique UNIQUE (verified_email);

-- Keeps verified_email equal to the person's address while it is confirmed.
-- Changing the address clears the confirmation (grant_invalidate_account), and
-- with it this column.
-- +goose StatementBegin
CREATE FUNCTION grant_verified_email() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.verified_email := CASE WHEN NEW.verified_email_version IS NULL THEN NULL
        ELSE (SELECT lower(email) FROM users WHERE id = NEW.user_id AND kind = 'person') END;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER account_security_state_verified_email
    BEFORE INSERT OR UPDATE ON account_security_state
    FOR EACH ROW EXECUTE FUNCTION grant_verified_email();

-- Confirms the person's current address. False, changing nothing, when
-- another person has already confirmed it.
-- +goose StatementBegin
CREATE FUNCTION grant_confirm_email(target uuid) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    UPDATE account_security_state
        SET verified_email_version = email_version, updated_at = clock_timestamp()
        WHERE user_id = target;
    RETURN true;
EXCEPTION WHEN unique_violation THEN
    RETURN false;
END;
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION grant_confirm_email(uuid);
DROP TRIGGER account_security_state_verified_email ON account_security_state;
DROP FUNCTION grant_verified_email();
ALTER TABLE account_security_state DROP COLUMN verified_email;
