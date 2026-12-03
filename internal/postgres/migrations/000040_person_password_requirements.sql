-- +goose Up
ALTER TABLE person_password_policy
    DROP CONSTRAINT person_password_policy_minimum_length_check,
    DROP CONSTRAINT person_password_policy_maximum_length_check,
    DROP CONSTRAINT person_password_policy_maximum_bytes_check,
    ALTER COLUMN minimum_length SET DEFAULT 10,
    ALTER COLUMN maximum_length SET DEFAULT 64,
    ALTER COLUMN maximum_bytes SET DEFAULT 256;
-- Preserve stronger operator-selected minimums while replacing the old default.
UPDATE person_password_policy SET
    minimum_length=CASE WHEN minimum_length=15 THEN 10 ELSE LEAST(GREATEST(minimum_length,10),64) END,
    maximum_length=64, maximum_bytes=256,denylist_revision='seclists-10k-913b32731749-grant2';
ALTER TABLE person_password_policy
    ADD CHECK (minimum_length BETWEEN 10 AND 64),
    ADD CHECK (maximum_length = 64),
    ADD CHECK (maximum_bytes = 256);

-- +goose Down
ALTER TABLE person_password_policy
    DROP CONSTRAINT person_password_policy_minimum_length_check,
    DROP CONSTRAINT person_password_policy_maximum_length_check,
    DROP CONSTRAINT person_password_policy_maximum_bytes_check,
    ALTER COLUMN minimum_length SET DEFAULT 15,
    ALTER COLUMN maximum_length SET DEFAULT 1024,
    ALTER COLUMN maximum_bytes SET DEFAULT 4096;
UPDATE person_password_policy SET minimum_length=GREATEST(minimum_length,15),maximum_length=1024,maximum_bytes=4096;
ALTER TABLE person_password_policy
    ADD CHECK (minimum_length BETWEEN 1 AND 1024),
    ADD CHECK (maximum_length = 1024),
    ADD CHECK (maximum_bytes = 4096);
