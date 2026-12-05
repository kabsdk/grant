-- +goose Up
-- Single sign-on links to a person who administers something only within an
-- hour of a root owner allowing it (grant credentials allow-oidc-link), and
-- every link made tells the person's confirmed address. Widened from what
-- the constraint allows now, like 000053.
ALTER TABLE users ADD COLUMN oidc_link_allowed_until timestamptz;
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'oidc_linked_notice') purposes;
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
