-- +goose Up
-- A password write whose result Grant couldn't confirm is finished: it no
-- longer blocks the person. Only a write still in flight does.
DROP INDEX person_password_one_unresolved;
CREATE UNIQUE INDEX person_password_one_in_flight ON person_password_operations(user_id)
    WHERE state = 'claimed';

-- +goose Down
DROP INDEX person_password_one_in_flight;
CREATE UNIQUE INDEX person_password_one_unresolved ON person_password_operations(user_id)
    WHERE state IN ('claimed', 'uncertain');
