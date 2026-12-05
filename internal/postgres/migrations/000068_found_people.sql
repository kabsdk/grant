-- +goose Up
-- How many of the entries a never-synced Grant found belong to people in
-- Grant, whose passwords go with them, and which of the shown ones do.
ALTER TABLE ldap_reconciler_state ADD COLUMN found_people integer NOT NULL DEFAULT 0 CHECK (found_people >= 0),
    ADD COLUMN found_people_entries text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE ldap_reconciler_state DROP COLUMN found_people, DROP COLUMN found_people_entries;
