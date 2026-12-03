-- +goose Up
-- Changing one's own password in My account emails a notice to the confirmed
-- address, as a reset already does. Mail always belongs to a workflow, which
-- the worker rechecks before sending, so a finished change gets a completed
-- password_change workflow that records the address the notice goes to.
ALTER TABLE account_workflows DROP CONSTRAINT account_workflows_purpose_check;
ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_purpose_check
    CHECK (purpose IN ('current_verification', 'email_change', 'recovery', 'enrollment', 'password_change'));
-- Such a workflow is only ever a record: it is born completed.
ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_password_change_completed
    CHECK (purpose <> 'password_change' OR (state = 'completed' AND previous_email IS NOT NULL));
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check
    CHECK (purpose IN ('current_verification','new_mailbox','email_change_notice',
        'email_change_completed_old','email_change_completed_new','enrollment','recovery','recovery_completed',
        'password_changed'));

-- +goose Down
DELETE FROM account_mail_outbox WHERE purpose='password_changed';
DELETE FROM account_workflows WHERE purpose='password_change';
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check
    CHECK (purpose IN ('current_verification','new_mailbox','email_change_notice',
        'email_change_completed_old','email_change_completed_new','enrollment','recovery','recovery_completed'));
ALTER TABLE account_workflows DROP CONSTRAINT account_workflows_password_change_completed;
ALTER TABLE account_workflows DROP CONSTRAINT account_workflows_purpose_check;
ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_purpose_check
    CHECK (purpose IN ('current_verification', 'email_change', 'recovery', 'enrollment'));
