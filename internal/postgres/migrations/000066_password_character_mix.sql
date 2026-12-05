-- +goose Up
-- Requiring upper case, lower case and a number becomes an option, off for
-- new installations (NIST SP 800-63B 3.1.1.2). An installation where people
-- have chosen passwords through Grant, or a root owner changed the rules,
-- keeps the rules it had.
ALTER TABLE person_password_policy ADD COLUMN require_mix boolean NOT NULL DEFAULT false;
ALTER TABLE person_password_policy ALTER COLUMN require_special SET DEFAULT false;
-- A change to the character rules is a new revision too, so the directory
-- gets it and a form showing the old rules is refused.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION grant_person_password_policy_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.minimum_length,NEW.maximum_length,NEW.maximum_bytes,NEW.maximum_age_seconds,
        NEW.history_count,NEW.denylist_revision,NEW.require_mix,NEW.require_special) IS DISTINCT FROM
       (OLD.minimum_length,OLD.maximum_length,OLD.maximum_bytes,OLD.maximum_age_seconds,
        OLD.history_count,OLD.denylist_revision,OLD.require_mix,OLD.require_special) THEN
        NEW.revision=OLD.revision+1;
        NEW.projection_status='pending';
        NEW.updated_at=transaction_timestamp();
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
UPDATE person_password_policy SET require_mix=kept, require_special=require_special AND kept
FROM (SELECT EXISTS(SELECT 1 FROM person_password_operations)
    OR EXISTS(SELECT 1 FROM audit_events WHERE event_type='person_password_policy.changed') AS kept) existing;

-- +goose Down
-- Before this, the mix was always required and a special character was by
-- default: where neither is required now, require a special character again.
UPDATE person_password_policy SET require_special=true WHERE NOT require_mix AND NOT require_special;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION grant_person_password_policy_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.minimum_length,NEW.maximum_length,NEW.maximum_bytes,NEW.maximum_age_seconds,
        NEW.history_count,NEW.denylist_revision) IS DISTINCT FROM
       (OLD.minimum_length,OLD.maximum_length,OLD.maximum_bytes,OLD.maximum_age_seconds,
        OLD.history_count,OLD.denylist_revision) THEN
        NEW.revision=OLD.revision+1;
        NEW.projection_status='pending';
        NEW.updated_at=transaction_timestamp();
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
ALTER TABLE person_password_policy ALTER COLUMN require_special SET DEFAULT true;
ALTER TABLE person_password_policy DROP COLUMN require_mix;
