-- +goose Up
-- confirmed_at is when the person at a Management session last proved it was
-- them: by signing in with a password or a fresh single sign-on, or by
-- confirming. Sensitive actions need it to be recent. An OIDC attempt that
-- confirms a session names it, and makes no new session.
ALTER TABLE web_sessions ADD COLUMN confirmed_at timestamptz;
ALTER TABLE oidc_sign_in_attempts ADD COLUMN confirm_session_id uuid REFERENCES web_sessions(id) ON DELETE CASCADE;

-- +goose Down
ALTER TABLE oidc_sign_in_attempts DROP COLUMN confirm_session_id;
ALTER TABLE web_sessions DROP COLUMN confirmed_at;
