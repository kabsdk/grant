-- +goose Up
-- Infrastructure only. No account credential issuer or public route is enabled.
CREATE TABLE account_security_state (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    email_version bigint NOT NULL DEFAULT 1 CHECK (email_version > 0),
    verified_email_version bigint CHECK (verified_email_version = email_version),
    credential_version bigint NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    recovery_version bigint NOT NULL DEFAULT 1 CHECK (recovery_version > 0),
    authentication_version bigint NOT NULL DEFAULT 1 CHECK (authentication_version > 0),
    lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
-- Existing and imported addresses have no reviewed verification provenance.
INSERT INTO account_security_state(user_id) SELECT id FROM users;

CREATE TABLE account_sign_in_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    method text NOT NULL DEFAULT '' CHECK (method IN ('', 'ldap', 'oidc')),
    configuration_hash bytea NOT NULL CHECK (octet_length(configuration_hash) = 32),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    oidc_attempt_version bigint NOT NULL DEFAULT 1 CHECK (oidc_attempt_version > 0)
);
INSERT INTO account_sign_in_state(configuration_hash) VALUES(decode(repeat('00',32),'hex'));

CREATE TABLE person_password_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    minimum_length integer NOT NULL DEFAULT 15 CHECK (minimum_length BETWEEN 1 AND 1024),
    maximum_length integer NOT NULL DEFAULT 1024 CHECK (maximum_length = 1024),
    maximum_bytes integer NOT NULL DEFAULT 4096 CHECK (maximum_bytes = 4096),
    maximum_age_seconds integer NOT NULL DEFAULT 0
        CHECK (maximum_age_seconds = 0 OR maximum_age_seconds BETWEEN 3600 AND 31536000),
    history_count integer NOT NULL DEFAULT 3 CHECK (history_count BETWEEN 0 AND 24),
    denylist_revision text NOT NULL DEFAULT 'unpackaged' CHECK (length(denylist_revision) BETWEEN 1 AND 128),
    applied_revision bigint CHECK (applied_revision > 0 AND applied_revision <= revision),
    projection_status text NOT NULL DEFAULT 'pending' CHECK (projection_status IN ('pending', 'applied', 'failed')),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    CHECK (projection_status <> 'applied' OR applied_revision = revision)
);
INSERT INTO person_password_policy DEFAULT VALUES;

CREATE TABLE account_workflows (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    purpose text NOT NULL CHECK (purpose IN ('current_verification', 'email_change', 'recovery', 'enrollment')),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'ready', 'completed', 'cancelled', 'expired', 'invalidated')),
    email_version bigint NOT NULL CHECK (email_version > 0),
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    recovery_version bigint NOT NULL CHECK (recovery_version > 0),
    lifecycle_version bigint NOT NULL CHECK (lifecycle_version > 0),
    proposed_email text,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz NOT NULL,
    ended_at timestamptz,
    UNIQUE (id, user_id),
    CHECK (expires_at > created_at),
    CHECK ((state IN ('pending', 'ready')) = (ended_at IS NULL)),
    CHECK ((purpose = 'email_change') = (proposed_email IS NOT NULL)),
    CHECK (proposed_email IS NULL OR (length(proposed_email) <= 254 AND proposed_email ~ '^[^[:space:]@]+@[^[:space:]@]+$'))
);
CREATE UNIQUE INDEX account_one_email_change ON account_workflows(user_id)
    WHERE purpose='email_change' AND state IN ('pending', 'ready');
CREATE INDEX account_workflows_active_user ON account_workflows(user_id) WHERE ended_at IS NULL;
CREATE INDEX account_workflows_expiry ON account_workflows(expires_at) WHERE ended_at IS NULL;

CREATE TABLE account_sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    family text NOT NULL CHECK (family IN ('preauthentication', 'account', 'reset', 'enrollment', 'oidc_correlation')),
    user_id uuid REFERENCES users(id),
    workflow_id uuid,
    authentication_method text CHECK (authentication_method IN ('ldap', 'oidc')),
    email_version bigint CHECK (email_version > 0),
    credential_version bigint CHECK (credential_version > 0),
    recovery_version bigint CHECK (recovery_version > 0),
    authentication_version bigint CHECK (authentication_version > 0),
    lifecycle_version bigint CHECK (lifecycle_version > 0),
    sign_in_revision bigint NOT NULL CHECK (sign_in_revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (id, user_id),
    FOREIGN KEY (workflow_id, user_id) REFERENCES account_workflows(id, user_id),
    CHECK (created_at < idle_expires_at AND idle_expires_at <= absolute_expires_at),
    CHECK (family IN ('preauthentication', 'oidc_correlation') OR
        (user_id IS NOT NULL AND credential_version IS NOT NULL AND lifecycle_version IS NOT NULL)),
    CHECK (family <> 'account' OR (authentication_method IS NOT NULL AND authentication_version IS NOT NULL)),
    CHECK (family NOT IN ('reset', 'enrollment') OR
        (workflow_id IS NOT NULL AND email_version IS NOT NULL AND recovery_version IS NOT NULL)),
    CHECK (family <> 'preauthentication' OR user_id IS NULL)
);
CREATE INDEX account_sessions_user ON account_sessions(user_id) WHERE revoked_at IS NULL;
CREATE INDEX account_sessions_expiry ON account_sessions(absolute_expires_at);

CREATE TABLE account_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES users(id),
    workflow_id uuid,
    session_id uuid,
    purpose text NOT NULL CHECK (purpose IN ('current_verification', 'new_mailbox', 'cancellation', 'recovery', 'enrollment', 'fresh_email')),
    authentication_method text CHECK (authentication_method IN ('ldap', 'oidc')),
    operation text CHECK (operation IN ('request_email', 'activate_email')),
    operation_hash bytea CHECK (octet_length(operation_hash) = 32),
    email_version bigint NOT NULL CHECK (email_version > 0),
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    recovery_version bigint NOT NULL CHECK (recovery_version > 0),
    authentication_version bigint NOT NULL CHECK (authentication_version > 0),
    lifecycle_version bigint NOT NULL CHECK (lifecycle_version > 0),
    sign_in_revision bigint NOT NULL CHECK (sign_in_revision > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    FOREIGN KEY (workflow_id, user_id) REFERENCES account_workflows(id, user_id),
    FOREIGN KEY (session_id, user_id) REFERENCES account_sessions(id, user_id),
    CHECK (expires_at > created_at),
    CHECK ((purpose = 'fresh_email' AND session_id IS NOT NULL AND operation IS NOT NULL
        AND operation_hash IS NOT NULL AND authentication_method IS NOT NULL)
        OR (purpose <> 'fresh_email' AND workflow_id IS NOT NULL AND session_id IS NULL
            AND operation IS NULL AND operation_hash IS NULL AND authentication_method IS NULL))
);
CREATE INDEX account_tokens_user ON account_tokens(user_id) WHERE revoked_at IS NULL AND consumed_at IS NULL;
CREATE INDEX account_tokens_workflow ON account_tokens(workflow_id);
CREATE INDEX account_tokens_expiry ON account_tokens(expires_at);

-- Attempts can be unbound before the provider identifies the person. The global
-- attempt version also fences callbacks already exchanging a code during unlink.
CREATE TABLE account_oidc_attempts (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    state_hash bytea NOT NULL UNIQUE CHECK (octet_length(state_hash) = 32),
    user_id uuid REFERENCES users(id),
    session_id uuid,
    purpose text NOT NULL CHECK (purpose IN ('sign_in', 'fresh_email')),
    sign_in_revision bigint NOT NULL CHECK (sign_in_revision > 0),
    oidc_attempt_version bigint NOT NULL CHECK (oidc_attempt_version > 0),
    authentication_version bigint CHECK (authentication_version > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    FOREIGN KEY (session_id, user_id) REFERENCES account_sessions(id, user_id),
    CHECK (expires_at > created_at),
    CHECK (purpose <> 'fresh_email' OR (user_id IS NOT NULL AND session_id IS NOT NULL AND authentication_version IS NOT NULL))
);
CREATE INDEX account_oidc_attempts_user ON account_oidc_attempts(user_id) WHERE revoked_at IS NULL;
CREATE INDEX account_oidc_attempts_expiry ON account_oidc_attempts(expires_at);

CREATE TABLE person_password_operations (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES users(id),
    source text NOT NULL CHECK (source IN ('cli', 'change', 'recovery', 'enrollment')),
    state text NOT NULL DEFAULT 'claimed' CHECK (state IN ('claimed', 'succeeded', 'rejected', 'not_sent', 'uncertain', 'resolved')),
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    recovery_version bigint NOT NULL CHECK (recovery_version > 0),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    deadline_at timestamptz NOT NULL,
    dispatched_at timestamptz,
    completed_at timestamptz,
    quarantine_until timestamptz,
    result_category text CHECK (result_category IN ('success', 'directory_rejected', 'not_sent', 'outcome_unknown', 'operator_resolved')),
    resolution_evidence text CHECK (resolution_evidence IN ('directory_completed', 'writer_stopped')),
    resolution_identifier text CHECK (resolution_identifier ~ '^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$'),
    CHECK (deadline_at > created_at),
    CHECK ((state = 'claimed') = (completed_at IS NULL)),
    CHECK ((state IN ('uncertain', 'resolved')) = (quarantine_until IS NOT NULL)),
    CHECK ((state = 'resolved' AND resolution_evidence IS NOT NULL AND resolution_identifier IS NOT NULL)
        OR (state <> 'resolved' AND resolution_evidence IS NULL AND resolution_identifier IS NULL)),
    CHECK ((state='claimed' AND result_category IS NULL) OR (result_category IS NOT NULL AND (
        (state='succeeded' AND result_category='success')
        OR (state='rejected' AND result_category='directory_rejected')
        OR (state='not_sent' AND result_category='not_sent')
        OR (state='uncertain' AND result_category='outcome_unknown')
        OR (state='resolved' AND result_category='operator_resolved'))))
);
CREATE UNIQUE INDEX person_password_one_unresolved ON person_password_operations(user_id)
    WHERE state IN ('claimed', 'uncertain');
CREATE INDEX person_password_operations_stale ON person_password_operations(deadline_at) WHERE state='claimed';
CREATE INDEX person_password_operations_user ON person_password_operations(user_id, created_at DESC);

-- The same invalidation primitive is used by triggers and the password claim.
-- Callers lock user, security state, workflows, then tokens. API tokens are
-- deliberately absent: their suspension/retirement rules remain unchanged.
-- +goose StatementBegin
CREATE FUNCTION grant_invalidate_account(target uuid, reason text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF reason NOT IN ('email', 'password', 'lifecycle', 'oidc') THEN
        RAISE EXCEPTION 'unsupported account invalidation';
    END IF;
    UPDATE account_security_state SET
        email_version=email_version+CASE WHEN reason='email' THEN 1 ELSE 0 END,
        verified_email_version=CASE WHEN reason='email' THEN NULL ELSE verified_email_version END,
        credential_version=credential_version+CASE WHEN reason IN ('password','lifecycle') THEN 1 ELSE 0 END,
        recovery_version=recovery_version+CASE WHEN reason IN ('email','password','lifecycle') THEN 1 ELSE 0 END,
        authentication_version=authentication_version+CASE WHEN reason IN ('oidc','lifecycle') THEN 1 ELSE 0 END,
        lifecycle_version=lifecycle_version+CASE WHEN reason='lifecycle' THEN 1 ELSE 0 END,
        updated_at=transaction_timestamp()
    WHERE user_id=target;

    IF reason <> 'oidc' THEN
        UPDATE account_workflows SET state='invalidated',ended_at=transaction_timestamp()
        WHERE user_id=target AND ended_at IS NULL;
    END IF;
    UPDATE account_tokens SET revoked_at=transaction_timestamp()
    WHERE user_id=target AND revoked_at IS NULL AND consumed_at IS NULL
      AND (reason <> 'oidc' OR authentication_method='oidc');
    UPDATE account_sessions SET revoked_at=transaction_timestamp()
    WHERE user_id=target AND revoked_at IS NULL AND
        (reason IN ('password','lifecycle') OR (reason='email' AND family IN ('reset','enrollment'))
         OR (reason='oidc' AND authentication_method='oidc'));

    IF reason IN ('password','lifecycle','oidc') THEN
        UPDATE account_sign_in_state SET oidc_attempt_version=oidc_attempt_version+1;
        DELETE FROM oidc_sign_in_attempts;
        UPDATE account_oidc_attempts SET revoked_at=transaction_timestamp()
        WHERE revoked_at IS NULL AND consumed_at IS NULL AND (user_id=target OR user_id IS NULL);
        UPDATE web_sessions SET revoked_at=transaction_timestamp()
        WHERE user_id=target AND revoked_at IS NULL AND
            (reason <> 'oidc' OR credential_type='oidc');
    END IF;
END;
$$;
-- +goose StatementEnd

-- Backstop direct writes and a previous management binary using this additive
-- schema. Cooperating adapters take exclusion locks BEFORE user-row locks;
-- triggers never acquire advisory locks after a row lock.
-- +goose StatementBegin
CREATE FUNCTION grant_account_user_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        INSERT INTO account_security_state(user_id) VALUES(NEW.id);
    ELSE
        IF NEW.email IS DISTINCT FROM OLD.email THEN
            PERFORM grant_invalidate_account(NEW.id,'email');
        END IF;
        IF NEW.status IS DISTINCT FROM OLD.status THEN
            PERFORM grant_invalidate_account(NEW.id,'lifecycle');
        END IF;
        IF OLD.oidc_issuer IS NOT NULL AND
            (NEW.oidc_issuer IS DISTINCT FROM OLD.oidc_issuer OR NEW.oidc_subject IS DISTINCT FROM OLD.oidc_subject) THEN
            PERFORM grant_invalidate_account(NEW.id,'oidc');
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER users_account_state AFTER INSERT OR UPDATE OF email,status,oidc_issuer,oidc_subject ON users
    FOR EACH ROW EXECUTE FUNCTION grant_account_user_state();

ALTER TABLE web_sessions
    ADD COLUMN credential_version bigint NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    ADD COLUMN lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0),
    ADD COLUMN authentication_version bigint NOT NULL DEFAULT 1 CHECK (authentication_version > 0),
    ADD COLUMN sign_in_revision bigint NOT NULL DEFAULT 1 CHECK (sign_in_revision > 0);
ALTER TABLE oidc_sign_in_attempts ADD COLUMN sign_in_revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN oidc_attempt_version bigint NOT NULL DEFAULT 1;

-- +goose Down
-- Down is for disposable development only. Production rollback retains this
-- schema, security versions and password outcomes; never undo account history.
DROP TRIGGER users_account_state ON users;
DROP FUNCTION grant_account_user_state();
DROP FUNCTION grant_invalidate_account(uuid,text);
ALTER TABLE oidc_sign_in_attempts DROP COLUMN sign_in_revision, DROP COLUMN oidc_attempt_version;
ALTER TABLE web_sessions DROP COLUMN credential_version, DROP COLUMN lifecycle_version,
    DROP COLUMN authentication_version, DROP COLUMN sign_in_revision;
DROP TABLE person_password_operations;
DROP TABLE account_oidc_attempts;
DROP TABLE account_tokens;
DROP TABLE account_sessions;
DROP TABLE account_workflows;
DROP TABLE person_password_policy;
DROP TABLE account_sign_in_state;
DROP TABLE account_security_state;
