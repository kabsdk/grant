-- +goose Up
-- When self-service password reset is off for a person, Forgot password sends
-- them a notice instead of a link: no token, just which groups turn it off and
-- that an administrator makes reset links. A notice belongs to a workflow of
-- its own, purpose notice, that is finished when it is made. It must not
-- belong to a link's workflow, because ending that workflow (the link was
-- used or replaced) cancels the workflow's unsent mail.
--
-- Both constraints are widened from what they allow now rather than
-- restated, so purposes that other migrations add are kept whichever runs
-- first.
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_workflows'::regclass AND c.conname = 'account_workflows_purpose_check'
        UNION SELECT 'notice') purposes;
    ALTER TABLE account_workflows DROP CONSTRAINT account_workflows_purpose_check;
    EXECUTE 'ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_purpose_check CHECK (purpose IN (' || allowed || '))';

    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'reset_blocked_notice') purposes;
    ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
    EXECUTE 'ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check CHECK (purpose IN (' || allowed || '))';
END;
$$;
-- +goose StatementEnd
-- A notice carries no token (account_mail_token_purpose already says so for
-- every purpose it doesn't list) and is never pending.
ALTER TABLE account_workflows ADD CONSTRAINT account_workflows_notice_finished
    CHECK (purpose <> 'notice' OR state = 'completed');

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain notice schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
