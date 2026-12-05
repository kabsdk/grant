-- +goose Up
-- sync_count counts the runs that changed the directory; each writes it to
-- the directory too. behind_count is the directory's count when it was ahead
-- of this database, as after restoring an older backup: sync then waits for
-- a root owner. found_changes counts what else syncing from this database
-- would change besides the entries it deletes. A root owner may then agree
-- to delete no entries at all, so confirmed_entries may be 0.
ALTER TABLE ldap_reconciler_state ADD COLUMN sync_count bigint NOT NULL DEFAULT 0 CHECK (sync_count >= 0),
    ADD COLUMN behind_count bigint CHECK (behind_count > 0),
    ADD COLUMN found_changes integer NOT NULL DEFAULT 0 CHECK (found_changes >= 0),
    DROP CONSTRAINT ldap_reconciler_state_confirmed_entries_check,
    ADD CONSTRAINT ldap_reconciler_state_confirmed_entries_check CHECK (confirmed_entries >= 0);

-- +goose Down
UPDATE ldap_reconciler_state SET confirmed_entries=NULL,confirmed_directory=NULL WHERE confirmed_entries=0;
ALTER TABLE ldap_reconciler_state DROP COLUMN sync_count, DROP COLUMN behind_count, DROP COLUMN found_changes,
    DROP CONSTRAINT ldap_reconciler_state_confirmed_entries_check,
    ADD CONSTRAINT ldap_reconciler_state_confirmed_entries_check CHECK (confirmed_entries > 0);
