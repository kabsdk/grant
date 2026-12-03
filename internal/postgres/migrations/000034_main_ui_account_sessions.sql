-- +goose Up
-- Private main-UI authority has a live web-session parent. No parent cookie or
-- derived bearer crosses the account socket or enters browser storage.
ALTER TABLE account_sessions ADD COLUMN parent_web_session_id uuid REFERENCES web_sessions(id);
ALTER TABLE account_sessions ADD CONSTRAINT account_sessions_web_parent_family
    CHECK (parent_web_session_id IS NULL OR family='account');
CREATE UNIQUE INDEX account_sessions_web_parent ON account_sessions(parent_web_session_id)
    WHERE parent_web_session_id IS NOT NULL;

-- +goose Down
-- Retain security state and audit history during application rollback.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM account_sessions WHERE parent_web_session_id IS NOT NULL) THEN
        RAISE EXCEPTION 'retain main UI account session bindings when rolling back the application';
    END IF;
END $$;
-- +goose StatementEnd
DROP INDEX account_sessions_web_parent;
ALTER TABLE account_sessions DROP CONSTRAINT account_sessions_web_parent_family;
ALTER TABLE account_sessions DROP COLUMN parent_web_session_id;
