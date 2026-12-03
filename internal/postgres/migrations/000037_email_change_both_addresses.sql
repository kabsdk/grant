-- +goose Up
-- A password-only account changes its recovery address only when both the
-- old and the new address confirm. The old address's existing link now offers
-- confirm or cancel; this records the confirmation.
ALTER TABLE account_workflows ADD COLUMN previous_mailbox_confirmed_at timestamptz;
ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_previous_mailbox_purpose
    CHECK (previous_mailbox_confirmed_at IS NULL OR purpose = 'email_change');

-- +goose Down
ALTER TABLE account_workflows DROP CONSTRAINT account_workflows_previous_mailbox_purpose;
ALTER TABLE account_workflows DROP COLUMN previous_mailbox_confirmed_at;
