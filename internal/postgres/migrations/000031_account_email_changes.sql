-- +goose Up
ALTER TABLE account_workflows ADD COLUMN previous_email text,
    ADD COLUMN mailbox_confirmed_at timestamptz;
UPDATE account_workflows w SET previous_email=u.email
    FROM users u WHERE w.user_id=u.id AND w.purpose='email_change';

ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check
    CHECK (purpose IN ('current_verification','new_mailbox','email_change_notice',
        'email_change_completed_old','email_change_completed_new'));
ALTER TABLE account_mail_outbox ALTER COLUMN token_id DROP NOT NULL;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_token_purpose
    CHECK ((purpose IN ('current_verification','new_mailbox','email_change_notice')) = (token_id IS NOT NULL));

CREATE TABLE account_directory_projection (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    observed_email_version bigint NOT NULL CHECK (observed_email_version > 0),
    applied_email_version bigint CHECK (applied_email_version > 0 AND applied_email_version <= observed_email_version),
    state text NOT NULL CHECK (state IN ('pending','applied','failed')),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    error_category text NOT NULL CHECK (error_category IN ('none','directory_unavailable','directory_rejected')),
    CHECK (state <> 'applied' OR applied_email_version = observed_email_version),
    CHECK ((state='failed') = (error_category <> 'none'))
);

-- Completed notices describe committed history and survive workflow closure.
-- Proof mail remains cancellable, including writes by older management binaries.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION grant_cancel_workflow_mail() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_id uuid;
BEGIN
    IF NEW.ended_at IS NOT NULL AND OLD.ended_at IS NULL THEN
        UPDATE account_tokens SET revoked_at=clock_timestamp()
        WHERE workflow_id=NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
        UPDATE account_mail_outbox SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'cancelled' END,
            payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
        WHERE workflow_id=NEW.id AND state<>'accepted'
            AND purpose IN ('current_verification','new_mailbox','email_change_notice');
        IF NEW.purpose='email_change' THEN
            INSERT INTO audit_events(event_type,source,payload,occurred_at)
            VALUES('account_email.change_ended','system',
                jsonb_build_object('user_id',NEW.user_id,'workflow_id',NEW.id,'state',NEW.state),clock_timestamp())
            RETURNING id INTO event_id;
            INSERT INTO audit_event_entities(audit_event_id,entity_type,entity_id,involvement,canonical_name,display_name)
            SELECT event_id,'user',id,'account',username,display_name FROM users WHERE id=NEW.user_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- Production rollback retains accepted addresses and proof/notice history.
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain email-change schema when rolling back the application';
END $$;
-- +goose StatementEnd
