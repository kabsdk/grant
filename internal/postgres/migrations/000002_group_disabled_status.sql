-- +goose Up
ALTER TABLE groups DROP CONSTRAINT groups_status_check;
ALTER TABLE groups ADD CONSTRAINT groups_status_check
    CHECK (status IN ('active', 'disabled', 'retired'));

-- +goose Down
UPDATE groups SET status = 'active' WHERE status = 'disabled';
ALTER TABLE groups DROP CONSTRAINT groups_status_check;
ALTER TABLE groups ADD CONSTRAINT groups_status_check
    CHECK (status IN ('active', 'retired'));
