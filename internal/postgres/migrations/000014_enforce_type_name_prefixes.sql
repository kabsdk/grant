-- +goose Up
ALTER TABLE groups ADD CONSTRAINT groups_name_prefix_check
    CHECK (name ~ '^g_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE roles ADD CONSTRAINT roles_name_prefix_check
    CHECK (name ~ '^r_[a-z0-9][a-z0-9._-]{0,60}$');
ALTER TABLE policies ADD CONSTRAINT policies_name_prefix_check
    CHECK (name ~ '^p_[a-z0-9][a-z0-9._-]{0,60}$');

-- +goose Down
ALTER TABLE policies DROP CONSTRAINT policies_name_prefix_check;
ALTER TABLE roles DROP CONSTRAINT roles_name_prefix_check;
ALTER TABLE groups DROP CONSTRAINT groups_name_prefix_check;
