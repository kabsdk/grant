-- +goose Up
-- Mail is retried until it expires (a link with the link, a notice after 24
-- hours) instead of five times. last_error keeps the relay's last answer,
-- with addresses taken out.
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_attempts_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_attempts_check CHECK (attempts >= 0);
ALTER TABLE account_mail_outbox ADD COLUMN last_error text NOT NULL DEFAULT ''
    CHECK (char_length(last_error) <= 300);

-- +goose Down
ALTER TABLE account_mail_outbox DROP COLUMN last_error;
UPDATE account_mail_outbox SET attempts = 5 WHERE attempts > 5;
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_attempts_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_attempts_check CHECK (attempts BETWEEN 0 AND 5);
