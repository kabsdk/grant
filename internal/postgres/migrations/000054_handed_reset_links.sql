-- +goose Up
-- An administrator can make a person a set-password link that Grant shows
-- once instead of emailing it: the way back for people whose self-service
-- password reset is off, and for anyone without a usable mailbox. It is an
-- enrollment workflow like an emailed link, but how it was delivered changes
-- what opening it proves. An emailed link proves the mailbox, so it confirms
-- the address; a handed link proves nothing about the mailbox, so it must not.
-- made_by is the administrator who made it, also on the notice that tells
-- the person's confirmed address about it.
ALTER TABLE account_workflows
    ADD COLUMN delivery text NOT NULL DEFAULT 'email' CHECK (delivery IN ('email', 'handed')),
    ADD COLUMN made_by uuid REFERENCES users(id),
    ADD CONSTRAINT account_workflows_handed_enrollment CHECK (delivery = 'email' OR purpose = 'enrollment'),
    ADD CONSTRAINT account_workflows_made_by_purpose CHECK (made_by IS NULL OR purpose IN ('enrollment', 'notice'));

-- The notice: "an administrator made a password reset link for your
-- account". Widened from what the constraint allows now, like 000053.
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'reset_link_notice') purposes;
    ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
    EXECUTE 'ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check CHECK (purpose IN (' || allowed || '))';
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain reset link schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
