-- +goose Up
-- The directory sync started in, as the sync describes it: its bases with
-- their entries' IDs and the attributes Grant names entries by. When sync
-- finds another, it stops and asks a root owner again; it keeps this, so
-- finding the old one again resumes it. A sync that started before this
-- records the directory at its next run.
ALTER TABLE ldap_reconciler_state
    ADD COLUMN started_directory text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE ldap_reconciler_state
    DROP COLUMN started_directory;
