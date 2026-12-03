-- +goose Up
-- Browsers a person has signed in to My account with. When people get
-- guessed at, their account's sign-in locks (login_throttles), and anyone can
-- cause that; a browser listed here still gets to try the right password, so
-- the person isn't kept out by others' guessing. Each browser keeps one
-- random token in a cookie; only its hash is stored, once per account signed
-- in with it. A browser stops counting after 5 wrong passwords in a row
-- (the row is deleted) or a year without a sign-in.
CREATE TABLE account_known_browsers (
    token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_signed_in_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    PRIMARY KEY (token_hash, user_id)
);
CREATE INDEX account_known_browsers_user_id ON account_known_browsers(user_id);
CREATE INDEX account_known_browsers_last_signed_in_at ON account_known_browsers(last_signed_in_at);

-- +goose Down
DROP TABLE account_known_browsers;
