-- +goose Up
-- A run started by Sync now or by agreeing to the first sync.
ALTER TABLE ldap_reconciliation_runs DROP CONSTRAINT ldap_reconciliation_runs_trigger_check,
    ADD CONSTRAINT ldap_reconciliation_runs_trigger_check CHECK (trigger IN ('startup', 'periodic', 'requested'));

-- +goose Down
UPDATE ldap_reconciliation_runs SET trigger='periodic' WHERE trigger='requested';
ALTER TABLE ldap_reconciliation_runs DROP CONSTRAINT ldap_reconciliation_runs_trigger_check,
    ADD CONSTRAINT ldap_reconciliation_runs_trigger_check CHECK (trigger IN ('startup', 'periodic'));
