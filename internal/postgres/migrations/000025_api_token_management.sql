-- +goose Up
-- API-token secrets are shown once. The inventory keeps only safe metadata.
ALTER TABLE api_tokens
    ADD COLUMN comment text NOT NULL DEFAULT '' CHECK (char_length(comment) <= 500),
    ADD COLUMN revoked_by_user_id uuid REFERENCES users(id);

-- Every current IAM administrator starts the new model without an old,
-- potentially permanent token. They deliberately create a fresh 24-hour one.
UPDATE api_tokens token SET revoked_at = transaction_timestamp()
FROM domain_owners owner
WHERE token.user_id = owner.user_id
  AND owner.domain_id = '00000000-0000-7000-8000-000000000000'
  AND owner.ended_at IS NULL AND token.revoked_at IS NULL;

-- Migration 24 protected only the built-in administrator. Replace it with
-- the same invariant for every active root owner.
DROP TRIGGER api_tokens_check_administrator ON api_tokens;
DROP FUNCTION grant_check_administrator_token();

-- +goose StatementBegin
CREATE FUNCTION grant_check_api_token() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    administrator boolean;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.name IS DISTINCT FROM OLD.name
           OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
           OR NEW.token_hint IS DISTINCT FROM OLD.token_hint
           OR NEW.created_at IS DISTINCT FROM OLD.created_at
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.issued_by_user_id IS DISTINCT FROM OLD.issued_by_user_id THEN
            RAISE EXCEPTION 'an API token cannot be changed or extended; revoke it and make a new one'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'a revoked API token stays revoked'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;

    -- Serialize every token creation with root-owner promotion. Taking this
    -- lock only after discovering an administrator would let an ordinary
    -- token race with the promotion that changes its authority.
    PERFORM 1 FROM users WHERE id=NEW.user_id FOR UPDATE;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND status='active') THEN
        RAISE EXCEPTION 'only an active user can receive an API token'
            USING ERRCODE = 'restrict_violation';
    END IF;
    SELECT EXISTS(
        SELECT 1 FROM domain_owners owner JOIN users account ON account.id=owner.user_id
        WHERE owner.user_id=NEW.user_id
          AND owner.domain_id='00000000-0000-7000-8000-000000000000'
          AND owner.ended_at IS NULL AND account.status='active' AND account.kind='person'
    ) INTO administrator;
    IF NOT administrator THEN
        RETURN NEW;
    END IF;
    IF NEW.expires_at IS NULL OR NEW.expires_at > transaction_timestamp() + interval '24 hours' THEN
        RAISE EXCEPTION 'an IAM administrator API token must expire within 24 hours'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM api_tokens WHERE user_id=NEW.user_id
               AND revoked_at IS NULL AND expires_at > transaction_timestamp()) THEN
        RAISE EXCEPTION 'IAM administrator already has an active API token; revoke it first'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER api_tokens_check BEFORE INSERT OR UPDATE ON api_tokens
    FOR EACH ROW EXECUTE FUNCTION grant_check_api_token();

-- +goose Down
DROP TRIGGER api_tokens_check ON api_tokens;
DROP FUNCTION grant_check_api_token();

-- Restore migration 24's narrower protection before removing the metadata.
-- +goose StatementBegin
CREATE FUNCTION grant_check_administrator_token() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id=NEW.user_id AND is_break_glass) THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
           OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
            RAISE EXCEPTION 'the administrator''s API token cannot be changed'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'a revoked API token stays revoked'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.expires_at IS NULL OR NEW.expires_at > transaction_timestamp() + interval '24 hours' THEN
        RAISE EXCEPTION 'the administrator''s API token must expire within 24 hours'
            USING ERRCODE = 'check_violation';
    END IF;
    PERFORM 1 FROM users WHERE id=NEW.user_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM api_tokens WHERE user_id=NEW.user_id AND revoked_at IS NULL
               AND expires_at > transaction_timestamp()) THEN
        RAISE EXCEPTION 'administrator already has a valid API token; revoke it first'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER api_tokens_check_administrator BEFORE INSERT OR UPDATE ON api_tokens
    FOR EACH ROW EXECUTE FUNCTION grant_check_administrator_token();
ALTER TABLE api_tokens DROP COLUMN revoked_by_user_id, DROP COLUMN comment;
