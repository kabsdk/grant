-- +goose Up
-- Replace link encryption outright. No worker can interpret legacy ciphertext
-- as ordinary payload. Operators reissue affected links after upgrade.
UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE consumed_at IS NULL AND revoked_at IS NULL
    AND id IN (SELECT token_id FROM account_mail_outbox WHERE payload IS NOT NULL);
UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
    WHERE payload IS NOT NULL;
ALTER TABLE account_mail_outbox DROP COLUMN key_id;
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_payload_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_payload_check
    CHECK (octet_length(payload) BETWEEN 2 AND 2048);
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_error_category_check;
UPDATE account_mail_outbox SET error_category='none' WHERE error_category='key_unavailable';
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_error_category_check
    CHECK (error_category IN ('none','smtp_temporary','smtp_rejected','payload_invalid'));

-- Retire the embedded adapter without touching management web sessions.
UPDATE account_sessions SET revoked_at=clock_timestamp()
    WHERE parent_web_session_id IS NOT NULL AND revoked_at IS NULL;
UPDATE account_tokens SET revoked_at=clock_timestamp()
    WHERE purpose='fresh_email' AND consumed_at IS NULL AND revoked_at IS NULL
    AND session_id IN (SELECT id FROM account_sessions WHERE parent_web_session_id IS NOT NULL);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain ordinary mail schema; rollback management only with account workers disabled';
END $$;
-- +goose StatementEnd
