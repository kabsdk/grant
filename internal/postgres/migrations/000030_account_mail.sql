-- +goose Up
-- Bearer material and recipients live only in authenticated ciphertext. Fixed
-- purpose/row references are enough to recheck eligibility before dispatch.
CREATE TABLE account_mail_outbox (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    workflow_id uuid NOT NULL,
    token_id uuid NOT NULL UNIQUE REFERENCES account_tokens(id),
    purpose text NOT NULL CHECK (purpose IN ('current_verification')),
    key_id text NOT NULL CHECK (key_id ~ '^[a-f0-9]{16}$'),
    payload bytea CHECK (octet_length(payload) BETWEEN 29 AND 2048),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','leased','retrying','accepted','failed','cancelled','expired')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    lease_id uuid,
    lease_until timestamptz,
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    accepted_at timestamptz,
    error_category text NOT NULL DEFAULT 'none' CHECK (error_category IN ('none','smtp_temporary','smtp_rejected','key_unavailable','payload_invalid')),
    FOREIGN KEY (workflow_id,user_id) REFERENCES account_workflows(id,user_id),
    CHECK ((state='leased') = (lease_id IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK (expires_at > created_at),
    CHECK (state NOT IN ('accepted','cancelled','expired') OR payload IS NULL),
    CHECK ((state='accepted') = (accepted_at IS NOT NULL))
);
CREATE INDEX account_mail_dispatch ON account_mail_outbox(next_attempt_at,created_at) WHERE payload IS NOT NULL;
CREATE INDEX account_mail_workflow ON account_mail_outbox(workflow_id,created_at DESC);
CREATE UNIQUE INDEX account_one_current_verification ON account_workflows(user_id)
    WHERE purpose='current_verification' AND ended_at IS NULL;
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip','oidc_global','oidc_ip','mail_user'));

-- Cancellation participates even when an older management binary edits a user.
-- In-flight SMTP may already have accepted a stale link; its proof is revoked.
-- +goose StatementBegin
CREATE FUNCTION grant_cancel_workflow_mail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.ended_at IS NOT NULL AND OLD.ended_at IS NULL THEN
        UPDATE account_mail_outbox SET state=CASE WHEN NEW.state='expired' THEN 'expired' ELSE 'cancelled' END,
            payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
        WHERE workflow_id=NEW.id AND state<>'accepted';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER account_workflow_mail_terminal AFTER UPDATE OF ended_at ON account_workflows
    FOR EACH ROW EXECUTE FUNCTION grant_cancel_workflow_mail();

-- +goose Down
-- Production rollback retains additive state and terminal proof/mail outcomes.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS(SELECT 1 FROM account_mail_outbox) THEN
        RAISE EXCEPTION 'retain mail schema when rolling back the application';
    END IF;
END $$;
-- +goose StatementEnd
DROP TRIGGER account_workflow_mail_terminal ON account_workflows;
DROP FUNCTION grant_cancel_workflow_mail();
DROP INDEX account_one_current_verification;
DROP TABLE account_mail_outbox;
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip','oidc_global','oidc_ip'));
