-- +goose Up
-- A request's emails: to an approver when it waits for them (waiting), and
-- to the requester once it is approved or rejected (decided). workflow_id is
-- the notice's workflow; the email reads the request when it is sent, and a
-- waiting one is dropped if the request was decided by then.
CREATE TABLE request_notices (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    access_request_id uuid NOT NULL REFERENCES access_requests(id),
    user_id uuid NOT NULL REFERENCES users(id),
    kind text NOT NULL CHECK (kind IN ('waiting', 'decided')),
    workflow_id uuid NOT NULL UNIQUE REFERENCES account_workflows(id),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    UNIQUE (access_request_id, user_id, kind)
);

-- The two emails. Widened from what the constraint allows now, like 000053.
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'request_waiting_notice' UNION SELECT 'request_decided_notice') purposes;
    ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
    EXECUTE 'ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check CHECK (purpose IN (' || allowed || '))';
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain request emails when rolling back the application';
END $$;
-- +goose StatementEnd
