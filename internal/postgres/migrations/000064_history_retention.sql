-- +goose Up
-- Sign-in events (browser sessions made, renewed and ended; refused
-- sign-ins) are kept for history.sign_in_days, then deleted. The rest of
-- history is kept for good: the database refuses to change or delete it.
-- The one change it allows is giving a pseudonymised retired person's
-- entries the pseudonym their users row now has (grant users pseudonymise).
-- TRUNCATE and the table owner's own changes are not stopped; this guards
-- against Grant's mistakes, not against whoever runs its database.

CREATE FUNCTION grant_sign_in_event(event_type text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT event_type LIKE 'web\_session.%' OR event_type LIKE 'account\_session.%'
        OR event_type LIKE '%\_login.failed' OR event_type = 'oidc_identity.mismatch'
$$;
CREATE INDEX audit_events_sign_in_idx ON audit_events (occurred_at) WHERE grant_sign_in_event(event_type);

ALTER TABLE users ADD COLUMN pseudonymised_at timestamptz;
ALTER TABLE users ADD CONSTRAINT users_pseudonymised_retired CHECK (pseudonymised_at IS NULL OR status = 'retired');

-- +goose StatementBegin
CREATE FUNCTION grant_history_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND grant_sign_in_event(OLD.event_type) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'history is append-only: % of a % event refused', TG_OP, OLD.event_type;
END;
$$;

CREATE FUNCTION grant_history_entities_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF EXISTS (SELECT 1 FROM audit_events WHERE id = OLD.audit_event_id AND grant_sign_in_event(event_type)) THEN
            RETURN OLD;
        END IF;
    ELSIF OLD.entity_type = 'user' AND (NEW.audit_event_id, NEW.entity_type, NEW.entity_id, NEW.involvement)
            = (OLD.audit_event_id, OLD.entity_type, OLD.entity_id, OLD.involvement)
        AND EXISTS (SELECT 1 FROM users WHERE id = OLD.entity_id AND pseudonymised_at IS NOT NULL
            AND username = NEW.canonical_name AND display_name = NEW.display_name) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'history is append-only: % refused', TG_OP;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION grant_history_append_only();
CREATE TRIGGER audit_event_entities_append_only BEFORE UPDATE OR DELETE ON audit_event_entities
    FOR EACH ROW EXECUTE FUNCTION grant_history_entities_append_only();

-- A person's last sign-in, which their page shows, outlives the sign-in
-- events. It follows them as they are recorded.
CREATE TABLE last_sign_ins (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    signed_in_at timestamptz NOT NULL,
    event_type text NOT NULL CHECK (event_type IN ('web_session.created', 'account_session.created'))
);
INSERT INTO last_sign_ins (user_id, signed_in_at, event_type)
SELECT DISTINCT ON (entity.entity_id) entity.entity_id, event.occurred_at, event.event_type
FROM audit_event_entities entity JOIN audit_events event ON event.id = entity.audit_event_id
WHERE entity.entity_type = 'user' AND event.event_type IN ('web_session.created', 'account_session.created')
    AND EXISTS (SELECT 1 FROM users WHERE id = entity.entity_id)
ORDER BY entity.entity_id, entity.audit_event_id DESC;

-- +goose StatementBegin
CREATE FUNCTION grant_note_last_sign_in() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO last_sign_ins (user_id, signed_in_at, event_type)
    SELECT NEW.entity_id, event.occurred_at, event.event_type FROM audit_events event
    WHERE event.id = NEW.audit_event_id AND event.event_type IN ('web_session.created', 'account_session.created')
        AND EXISTS (SELECT 1 FROM users WHERE id = NEW.entity_id)
    ON CONFLICT (user_id) DO UPDATE SET signed_in_at = EXCLUDED.signed_in_at, event_type = EXCLUDED.event_type
        WHERE last_sign_ins.signed_in_at <= EXCLUDED.signed_in_at;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_event_entities_last_sign_in AFTER INSERT ON audit_event_entities
    FOR EACH ROW WHEN (NEW.entity_type = 'user') EXECUTE FUNCTION grant_note_last_sign_in();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain history retention schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
