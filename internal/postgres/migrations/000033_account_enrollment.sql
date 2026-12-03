-- +goose Up
CREATE UNIQUE INDEX account_one_enrollment ON account_workflows(user_id)
    WHERE purpose='enrollment' AND ended_at IS NULL;
ALTER TABLE account_workflows ADD COLUMN enrollment_password_mode text
    CHECK (enrollment_password_mode IN ('native','external'));
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check
    CHECK (purpose IN ('current_verification','new_mailbox','email_change_notice',
        'email_change_completed_old','email_change_completed_new','enrollment'));
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_token_purpose;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_token_purpose
    CHECK ((purpose IN ('current_verification','new_mailbox','email_change_notice','enrollment')) = (token_id IS NOT NULL));

-- Terminal enrollment records fence all remaining limited authority and mail,
-- including direct edits from an older management binary. One terminal audit.
-- +goose StatementBegin
CREATE FUNCTION grant_end_enrollment() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_id uuid;
BEGIN
    IF NEW.purpose='enrollment' AND NEW.ended_at IS NOT NULL AND OLD.ended_at IS NULL THEN
        UPDATE account_tokens SET revoked_at=clock_timestamp()
            WHERE workflow_id=NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
        UPDATE account_sessions SET revoked_at=clock_timestamp()
            WHERE workflow_id=NEW.id AND revoked_at IS NULL;
        UPDATE account_mail_outbox SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'cancelled' END,
            payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
            WHERE workflow_id=NEW.id AND state<>'accepted';
        INSERT INTO audit_events(event_type,source,payload,occurred_at)
            VALUES('account_enrollment.ended','system',jsonb_build_object('user_id',NEW.user_id,
                'workflow_id',NEW.id,'state',NEW.state),clock_timestamp()) RETURNING id INTO event_id;
        INSERT INTO audit_event_entities(audit_event_id,entity_type,entity_id,involvement,canonical_name,display_name)
            SELECT event_id,'user',id,'account',username,display_name FROM users WHERE id=NEW.user_id;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER account_enrollment_terminal AFTER UPDATE OF ended_at ON account_workflows
    FOR EACH ROW EXECUTE FUNCTION grant_end_enrollment();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain enrollment schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
