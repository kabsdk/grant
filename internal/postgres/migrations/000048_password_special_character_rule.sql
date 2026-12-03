-- +goose Up
-- Root owners may stop requiring a special character in people's passwords.
-- It stays required until they do.
ALTER TABLE person_password_policy ADD COLUMN require_special boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE person_password_policy DROP COLUMN require_special;
