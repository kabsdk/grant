-- +goose Up
-- A request says how long it asks for: a duration from the day it is
-- approved, or none for no end; the target's time limit still bounds it. Each
-- approver may choose the same or shorter, and the shortest choice is given.
-- service_id is the My account service it was asked through. keep_longer
-- marks a request to keep direct access that has a last day; approving it
-- moves that day. ends_on is the last day the approval gave.
ALTER TABLE access_requests
    ADD COLUMN duration text NOT NULL DEFAULT 'none' CHECK (duration IN ('1w', '1m', '3m', '6m', '1y', 'none')),
    ADD COLUMN service_id uuid REFERENCES services(id),
    ADD COLUMN keep_longer boolean NOT NULL DEFAULT false,
    ADD COLUMN ends_on date,
    ADD CONSTRAINT access_requests_reason_length CHECK (char_length(reason) <= 500) NOT VALID;
ALTER TABLE approval_decisions
    ADD COLUMN duration text CHECK (duration IN ('1w', '1m', '3m', '6m', '1y', 'none')),
    ADD CONSTRAINT approval_decisions_duration CHECK ((decision = 'approve') = (duration IS NOT NULL)) NOT VALID;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain request durations and services when rolling back the application';
END $$;
-- +goose StatementEnd
