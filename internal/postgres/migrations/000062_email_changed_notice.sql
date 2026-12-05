-- +goose Up
-- When an administrator changes a person's email, the previous address, if it
-- was confirmed, gets a notice: no link, nothing to approve, so a person who
-- lost that mailbox can still be helped. Widened from what the constraint
-- allows now, like 000053.
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'email_changed_notice') purposes;
    ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
    EXECUTE 'ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check CHECK (purpose IN (' || allowed || '))';
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain notice schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
