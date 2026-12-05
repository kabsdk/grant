-- +goose Up
-- Access can end by itself. A group or role may have a time limit: the
-- longest anyone may have it directly or through a request. A membership or
-- role assignment may have a last day, ends_on; Grant ends it the day after,
-- in UTC. end_set_at is when that day was last chosen, so a reminder is only
-- sent for an end that was set further ahead than the reminder.
ALTER TABLE groups ADD COLUMN time_limit text CHECK (time_limit IN ('1w', '1m', '3m', '6m', '1y'));
ALTER TABLE roles ADD COLUMN time_limit text CHECK (time_limit IN ('1w', '1m', '3m', '6m', '1y'));

-- created_by is who gave it: the person who added it, or the last approver of
-- its request. It is empty for what was given before this and by Grant itself.
ALTER TABLE user_group_memberships
    ADD COLUMN ends_on date,
    ADD COLUMN end_set_at timestamptz,
    ADD COLUMN created_by uuid REFERENCES users(id),
    ADD CONSTRAINT user_group_memberships_end_set CHECK ((ends_on IS NULL) = (end_set_at IS NULL));
ALTER TABLE user_role_assignments
    ADD COLUMN ends_on date,
    ADD COLUMN end_set_at timestamptz,
    ADD COLUMN created_by uuid REFERENCES users(id),
    ADD CONSTRAINT user_role_assignments_end_set CHECK ((ends_on IS NULL) = (end_set_at IS NULL));
CREATE INDEX user_group_memberships_ending ON user_group_memberships (ends_on) WHERE ended_at IS NULL AND ends_on IS NOT NULL;
CREATE INDEX user_role_assignments_ending ON user_role_assignments (ends_on) WHERE ended_at IS NULL AND ends_on IS NOT NULL;

-- role_holders also says when each holding ends; r_iam_user never does.
CREATE OR REPLACE VIEW role_holders AS
SELECT assignment.user_id, assignment.role_id, false AS automatic, assignment.ends_on
FROM user_role_assignments assignment WHERE assignment.ended_at IS NULL
UNION ALL
SELECT member.id, role.id, true, NULL::date
FROM users member JOIN roles role ON role.builtin AND role.name = 'r_iam_user'
WHERE NOT member.is_break_glass;

-- A reminder that access ends: one per membership or assignment, last day
-- and stage (14 days before, then 1), whether or not it was emailed. Choosing
-- another last day starts the reminders again. workflow_id is the notice's
-- workflow; it is empty when there was nobody to email, such as a person
-- without a confirmed address. The email reads ends_with, the groups that end
-- with it, and keep_in_my_account, whether My account can ask to keep it, as
-- they were when it was queued.
CREATE TABLE access_reminders (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    membership_id uuid REFERENCES user_group_memberships(id),
    assignment_id uuid REFERENCES user_role_assignments(id),
    ends_on date NOT NULL,
    days_before integer NOT NULL CHECK (days_before IN (14, 1)),
    workflow_id uuid REFERENCES account_workflows(id),
    ends_with text[] NOT NULL DEFAULT '{}',
    keep_in_my_account boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    CHECK ((membership_id IS NULL) <> (assignment_id IS NULL)),
    UNIQUE (membership_id, ends_on, days_before),
    UNIQUE (assignment_id, ends_on, days_before)
);
CREATE INDEX access_reminders_workflow ON access_reminders (workflow_id) WHERE workflow_id IS NOT NULL;

-- The reminder email. Widened from what the constraint allows now, like 000053.
-- +goose StatementBegin
DO $$
DECLARE
    allowed text;
BEGIN
    SELECT string_agg(DISTINCT quote_literal(value), ',') INTO allowed FROM (
        SELECT m[1] AS value FROM pg_constraint c,
            regexp_matches(pg_get_constraintdef(c.oid), '''([a-z_]+)''', 'g') m
        WHERE c.conrelid = 'account_mail_outbox'::regclass AND c.conname = 'account_mail_outbox_purpose_check'
        UNION SELECT 'access_ending_notice') purposes;
    ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
    EXECUTE 'ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check CHECK (purpose IN (' || allowed || '))';
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain end dates and reminders when rolling back the application';
END $$;
-- +goose StatementEnd
