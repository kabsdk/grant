-- +goose Up
ALTER TABLE users ADD COLUMN is_break_glass boolean NOT NULL DEFAULT false;
ALTER TABLE roles ADD COLUMN is_system boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE roles DROP COLUMN is_system;
ALTER TABLE users DROP COLUMN is_break_glass;
