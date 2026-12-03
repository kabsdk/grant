-- +goose Up
-- The break-glass administrator has at most one valid API token, which
-- lasts at most a day. It is made and revoked only on purpose, with
-- `grant admin create-token` and `grant admin revoke-token` or on the
-- administrator's own page; making one while another is valid is refused.
--
-- The permanent token `grant bootstrap` used to make is revoked here.
UPDATE api_tokens SET revoked_at = transaction_timestamp()
WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE is_break_glass);

-- +goose StatementBegin
CREATE FUNCTION grant_check_administrator_token() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND is_break_glass) THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.token_hash IS DISTINCT FROM OLD.token_hash
           OR NEW.user_id IS DISTINCT FROM OLD.user_id THEN
            RAISE EXCEPTION 'the administrator''s API token can''t be changed or extended; revoke it and make a new one'
                USING ERRCODE = 'restrict_violation';
        END IF;
        IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
            RAISE EXCEPTION 'a revoked API token stays revoked' USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.expires_at IS NULL OR NEW.expires_at > transaction_timestamp() + interval '24 hours' THEN
        RAISE EXCEPTION 'the administrator''s API token must expire within 24 hours'
            USING ERRCODE = 'check_violation';
    END IF;
    -- Serialize two attempts at once, then refuse a second valid token.
    PERFORM 1 FROM users WHERE id = NEW.user_id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM api_tokens WHERE user_id = NEW.user_id AND revoked_at IS NULL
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

-- +goose Down
DROP TRIGGER api_tokens_check_administrator ON api_tokens;
DROP FUNCTION grant_check_administrator_token();
