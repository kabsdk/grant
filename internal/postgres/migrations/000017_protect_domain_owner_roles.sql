-- +goose Up
-- A domain's owner role is created with the domain and is fixed: it cannot be
-- edited, disabled, retired, deleted, or turned back into an ordinary role.
-- The application refuses these changes; this trigger makes the rule hold for
-- every code path. The only permitted change is retiring the role after its
-- domain has been retired.

-- +goose StatementBegin
CREATE FUNCTION grant_protect_domain_owner_role() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.owner_of_domain_id IS NOT NULL THEN
            RAISE EXCEPTION 'a domain owner role cannot be deleted'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.owner_of_domain_id IS NULL THEN
        IF NEW.owner_of_domain_id IS NOT NULL THEN
            RAISE EXCEPTION 'an existing role cannot become a domain owner role'
                USING ERRCODE = 'restrict_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.owner_of_domain_id IS DISTINCT FROM OLD.owner_of_domain_id
       OR NEW.name IS DISTINCT FROM OLD.name
       OR NEW.domain_id IS DISTINCT FROM OLD.domain_id
       OR NEW.display_name IS DISTINCT FROM OLD.display_name
       OR NEW.description IS DISTINCT FROM OLD.description
       OR NEW.is_system IS DISTINCT FROM OLD.is_system
       OR (NEW.status IS DISTINCT FROM OLD.status AND NOT (
            NEW.status = 'retired'
            AND EXISTS (SELECT 1 FROM domains WHERE id = OLD.owner_of_domain_id AND status = 'retired')))
    THEN
        RAISE EXCEPTION 'a domain owner role cannot be edited, disabled, or retired; it is retired together with its domain'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER roles_protect_domain_owner
    BEFORE UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION grant_protect_domain_owner_role();

-- +goose Down
DROP TRIGGER roles_protect_domain_owner ON roles;
DROP FUNCTION grant_protect_domain_owner_role();
