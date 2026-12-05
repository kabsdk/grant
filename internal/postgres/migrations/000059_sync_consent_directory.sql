-- +goose Up
-- A root owner's agreement that a never-synced Grant deletes what it found
-- holds for one directory: its address, its bases and the IDs of the base
-- entries. When sync finds any of them changed, it asks again; so does an
-- agreement given before this.
ALTER TABLE ldap_reconciler_state
    ADD COLUMN found_directory text NOT NULL DEFAULT '',
    ADD COLUMN confirmed_directory text;

-- +goose Down
ALTER TABLE ldap_reconciler_state
    DROP COLUMN found_directory,
    DROP COLUMN confirmed_directory;
