-- +goose Up
-- The application refuses every ordinary change to the break-glass user, the
-- system IAM administrator role, and the assignment between them. These
-- triggers make the same rule hold for any code path, including a future bug.
-- Only bootstrap inserts these rows; nothing may update or delete them.

-- +goose StatementBegin
CREATE FUNCTION grant_protect_break_glass_user() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.is_break_glass OR (TG_OP = 'UPDATE' AND NEW.is_break_glass) THEN
        RAISE EXCEPTION 'the break-glass user is managed only from the command line'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION grant_protect_system_role() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.is_system OR (TG_OP = 'UPDATE' AND NEW.is_system) THEN
        RAISE EXCEPTION 'the system IAM administrator role is managed only from the command line'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION grant_protect_break_glass_assignment() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.ended_at IS NULL
       AND EXISTS (SELECT 1 FROM users WHERE id = OLD.user_id AND is_break_glass)
       AND EXISTS (SELECT 1 FROM roles WHERE id = OLD.role_id AND is_system) THEN
        RAISE EXCEPTION 'the break-glass administrator assignment cannot be ended'
            USING ERRCODE = 'restrict_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER users_protect_break_glass
    BEFORE UPDATE OR DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION grant_protect_break_glass_user();
CREATE TRIGGER roles_protect_system
    BEFORE UPDATE OR DELETE ON roles
    FOR EACH ROW EXECUTE FUNCTION grant_protect_system_role();
CREATE TRIGGER user_role_assignments_protect_break_glass
    BEFORE UPDATE OR DELETE ON user_role_assignments
    FOR EACH ROW EXECUTE FUNCTION grant_protect_break_glass_assignment();

-- +goose Down
DROP TRIGGER user_role_assignments_protect_break_glass ON user_role_assignments;
DROP TRIGGER roles_protect_system ON roles;
DROP TRIGGER users_protect_break_glass ON users;
DROP FUNCTION grant_protect_break_glass_assignment();
DROP FUNCTION grant_protect_system_role();
DROP FUNCTION grant_protect_break_glass_user();
