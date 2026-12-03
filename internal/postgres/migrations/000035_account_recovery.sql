-- +goose Up
-- Intake does no identity lookup on the synchronous public request path.
CREATE TABLE account_recovery_intake (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    key_id text NOT NULL CHECK (key_id ~ '^[a-f0-9]{16}$'),
    payload bytea CHECK (octet_length(payload) BETWEEN 29 AND 2048),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','leased','completed','expired')),
    lease_id uuid,
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
    CHECK ((state='leased') = (lease_id IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK (state NOT IN ('completed','expired') OR payload IS NULL),
    CHECK (expires_at>created_at)
);
CREATE INDEX account_recovery_intake_dispatch ON account_recovery_intake(created_at) WHERE payload IS NOT NULL;
CREATE UNIQUE INDEX account_one_proven_recovery ON account_workflows(user_id)
    WHERE purpose='recovery' AND state='ready' AND ended_at IS NULL;
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip',
        'oidc_global','oidc_ip','mail_user','recovery_global','recovery_ip','recovery_identifier'));
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_outbox_purpose_check;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_outbox_purpose_check
    CHECK (purpose IN ('current_verification','new_mailbox','email_change_notice',
        'email_change_completed_old','email_change_completed_new','enrollment','recovery','recovery_completed'));
ALTER TABLE account_mail_outbox DROP CONSTRAINT account_mail_token_purpose;
ALTER TABLE account_mail_outbox ADD CONSTRAINT account_mail_token_purpose
    CHECK ((purpose IN ('current_verification','new_mailbox','email_change_notice','enrollment','recovery')) = (token_id IS NOT NULL));

-- All terminal transitions fence reset-only sessions, including edits by old binaries.
-- +goose StatementBegin
CREATE FUNCTION grant_end_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE event_id uuid;
BEGIN
    IF NEW.purpose='recovery' AND NEW.ended_at IS NOT NULL AND OLD.ended_at IS NULL THEN
        UPDATE account_tokens SET revoked_at=clock_timestamp()
            WHERE workflow_id=NEW.id AND consumed_at IS NULL AND revoked_at IS NULL;
        UPDATE account_sessions SET revoked_at=clock_timestamp()
            WHERE workflow_id=NEW.id AND revoked_at IS NULL;
        INSERT INTO audit_events(event_type,source,payload,occurred_at)
            VALUES('account_recovery.ended','system',jsonb_build_object('user_id',NEW.user_id,
                'workflow_id',NEW.id,'state',NEW.state),clock_timestamp()) RETURNING id INTO event_id;
        INSERT INTO audit_event_entities(audit_event_id,entity_type,entity_id,involvement,canonical_name,display_name)
            SELECT event_id,'user',id,'account',username,display_name FROM users WHERE id=NEW.user_id;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER account_recovery_terminal AFTER UPDATE OF ended_at ON account_workflows
    FOR EACH ROW EXECUTE FUNCTION grant_end_recovery();

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'retain recovery schema and evidence when rolling back the application';
END $$;
-- +goose StatementEnd
