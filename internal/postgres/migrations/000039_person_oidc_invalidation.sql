-- +goose Up
-- Unbound OIDC attempts are checked against the eventual person's cutoff.
-- Security changes no longer cancel other people's sign-ins.
ALTER TABLE account_security_state ADD COLUMN oidc_sign_in_after timestamptz NOT NULL DEFAULT '-infinity';
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION grant_invalidate_account(target uuid, reason text) RETURNS void LANGUAGE plpgsql AS $$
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
        oidc_sign_in_after=CASE WHEN reason IN ('password','lifecycle','oidc') THEN clock_timestamp() ELSE oidc_sign_in_after END,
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
        UPDATE account_oidc_attempts SET revoked_at=transaction_timestamp()
        WHERE revoked_at IS NULL AND consumed_at IS NULL AND user_id=target;
        UPDATE web_sessions SET revoked_at=transaction_timestamp()
        WHERE user_id=target AND revoked_at IS NULL AND
            (reason <> 'oidc' OR credential_type='oidc');
    END IF;
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION grant_invalidate_account(target uuid, reason text) RETURNS void LANGUAGE plpgsql AS $$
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
ALTER TABLE account_security_state DROP COLUMN oidc_sign_in_after;
