-- +goose Up
-- People need an address for LDAP/Authelia onboarding. Service accounts have
-- no mailbox. The protected recovery administrator is the one exception.
-- Refuse ambiguous existing rows instead of inventing or discarding data.
-- +goose StatementBegin
DO $$
DECLARE
    invalid text;
BEGIN
    SELECT string_agg(username, ', ' ORDER BY username) INTO invalid
    FROM users
    WHERE NOT is_break_glass AND (
        (kind='person' AND (btrim(email)='' OR email !~ '^[^[:space:]@]+@[^[:space:]@]+$'))
        OR (kind='service' AND email<>''));
    IF invalid IS NOT NULL THEN
        RAISE EXCEPTION 'fix email addresses before upgrading these users: %', invalid;
    END IF;

    SELECT string_agg(account.username, ', ' ORDER BY account.username) INTO invalid
    FROM domain_owners owner JOIN users account ON account.id=owner.user_id
    WHERE owner.domain_id='00000000-0000-7000-8000-000000000000'
      AND owner.ended_at IS NULL AND account.kind<>'person';
    IF invalid IS NOT NULL THEN
        RAISE EXCEPTION 'only people may be IAM administrators; remove these root owners first: %', invalid;
    END IF;
END;
$$;
-- +goose StatementEnd

ALTER TABLE users ADD CONSTRAINT users_email_matches_kind CHECK (
    is_break_glass
    OR (kind='person' AND btrim(email)<>'' AND email ~ '^[^[:space:]@]+@[^[:space:]@]+$')
    OR (kind='service' AND email='')
);

-- Promotion to root owner is serialized with token creation and is refused
-- until the person explicitly revokes every active ordinary token.
-- +goose StatementBegin
CREATE FUNCTION grant_check_root_owner() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    account_kind text;
BEGIN
    IF NEW.domain_id<>'00000000-0000-7000-8000-000000000000'
       OR NEW.ended_at IS NOT NULL THEN
        RETURN NEW;
    END IF;
    SELECT kind INTO account_kind FROM users WHERE id=NEW.user_id FOR UPDATE;
    IF account_kind<>'person' THEN
        RAISE EXCEPTION 'only a person may be an IAM administrator'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM api_tokens WHERE user_id=NEW.user_id
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at>transaction_timestamp())) THEN
        RAISE EXCEPTION 'revoke the user''s active API tokens before making them an IAM administrator'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER domain_owners_check_root_owner BEFORE INSERT OR UPDATE ON domain_owners
    FOR EACH ROW EXECUTE FUNCTION grant_check_root_owner();

-- The administrator password now exists only in GRANT_ADMIN_PASSWORD.
DROP TABLE password_credentials;

-- +goose Down
CREATE TABLE password_credentials (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    password_hash text NOT NULL CHECK (password_hash <> ''),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    changed_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
DROP TRIGGER domain_owners_check_root_owner ON domain_owners;
DROP FUNCTION grant_check_root_owner();
ALTER TABLE users DROP CONSTRAINT users_email_matches_kind;
