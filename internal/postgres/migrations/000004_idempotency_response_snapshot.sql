-- +goose Up
ALTER TABLE api_idempotency_keys ADD COLUMN response_snapshot jsonb;
-- Rows written by the preceding local-demo migration do not contain an exact
-- response and therefore cannot safely be replayed. The cache is disposable;
-- discard those rows instead of manufacturing an incorrect snapshot.
DELETE FROM api_idempotency_keys;
ALTER TABLE api_idempotency_keys ALTER COLUMN response_snapshot SET NOT NULL;

-- +goose Down
ALTER TABLE api_idempotency_keys DROP COLUMN response_snapshot;
