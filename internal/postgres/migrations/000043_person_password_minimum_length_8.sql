-- +goose Up
ALTER TABLE person_password_policy
    DROP CONSTRAINT person_password_policy_minimum_length_check,
    ALTER COLUMN minimum_length SET DEFAULT 8;
-- Preserve stronger operator-selected minimums while replacing the old default.
UPDATE person_password_policy SET minimum_length=8,
    revision=revision+1,projection_status='pending',updated_at=transaction_timestamp()
    WHERE minimum_length=10;
ALTER TABLE person_password_policy
    ADD CHECK (minimum_length BETWEEN 8 AND 64);

-- +goose Down
ALTER TABLE person_password_policy
    DROP CONSTRAINT person_password_policy_minimum_length_check,
    ALTER COLUMN minimum_length SET DEFAULT 10;
UPDATE person_password_policy SET minimum_length=10,
    revision=revision+1,projection_status='pending',updated_at=transaction_timestamp()
    WHERE minimum_length<10;
ALTER TABLE person_password_policy
    ADD CHECK (minimum_length BETWEEN 10 AND 64);
