-- +goose Up
-- grant serve deletes sign-in locks and sessions a day after they end. These
-- indexes let the database check, for each session it deletes, that nothing
-- names it any more.
CREATE INDEX account_tokens_session ON account_tokens(session_id) WHERE session_id IS NOT NULL;
CREATE INDEX account_oidc_attempts_session ON account_oidc_attempts(session_id) WHERE session_id IS NOT NULL;
CREATE INDEX account_oidc_attempts_initiating_session ON account_oidc_attempts(initiating_session_id)
    WHERE initiating_session_id IS NOT NULL;

-- +goose Down
DROP INDEX account_oidc_attempts_initiating_session;
DROP INDEX account_oidc_attempts_session;
DROP INDEX account_tokens_session;
