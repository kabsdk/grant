-- +goose Up
-- Package the offline list without asserting any directory projection trust.
UPDATE person_password_policy SET denylist_revision='seclists-10k-913b32731749-grant1',
    revision=revision+1,projection_status='pending',updated_at=transaction_timestamp();

-- Backstop private SQL policy edits. Projection observations do not change a
-- policy revision. Cooperating edits/projectors take PolicyLock first.
-- +goose StatementBegin
CREATE FUNCTION grant_person_password_policy_revision() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER person_password_policy_revision BEFORE UPDATE ON person_password_policy
    FOR EACH ROW EXECUTE FUNCTION grant_person_password_policy_revision();

-- +goose Down
DROP TRIGGER person_password_policy_revision ON person_password_policy;
DROP FUNCTION grant_person_password_policy_revision();
-- Production rollback retains policy revisions and the packaged denylist.
