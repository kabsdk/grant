-- +goose Up
-- Backend-owned account attempts are separate from management OIDC attempts.
ALTER TABLE account_oidc_attempts
 ADD COLUMN correlation_hash bytea UNIQUE CHECK(octet_length(correlation_hash)=32),
 ADD COLUMN initiating_session_id uuid REFERENCES account_sessions(id),
 ADD COLUMN nonce text CHECK(length(nonce)=43),
 ADD COLUMN pkce_verifier text CHECK(length(pkce_verifier)=43),
 ADD COLUMN goal jsonb,
 ADD COLUMN security_snapshot jsonb;
ALTER TABLE account_oidc_attempts ADD CONSTRAINT account_oidc_material CHECK (
 (correlation_hash IS NULL AND initiating_session_id IS NULL AND nonce IS NULL AND pkce_verifier IS NULL)
 OR (correlation_hash IS NOT NULL AND initiating_session_id IS NOT NULL AND
   ((consumed_at IS NULL AND nonce IS NOT NULL AND pkce_verifier IS NOT NULL) OR consumed_at IS NOT NULL)));

CREATE TABLE account_oidc_links (
 user_id uuid NOT NULL REFERENCES users(id),
 issuer text NOT NULL CHECK(length(issuer) BETWEEN 1 AND 2048),
 subject text NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
 client_id text NOT NULL CHECK(length(client_id) BETWEEN 1 AND 256),
 provenance text NOT NULL CHECK(provenance ~ '^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$'),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(issuer,subject,client_id),
 UNIQUE(user_id,issuer,client_id)
);
-- Link edits fence in-flight callbacks and revoke provider-derived authority.
-- Cooperating private commands acquire the per-person lock before user rows.
-- +goose StatementBegin
CREATE FUNCTION grant_account_oidc_link_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  PERFORM grant_invalidate_account(OLD.user_id,'oidc'); RETURN OLD;
 END IF;
 PERFORM grant_invalidate_account(NEW.user_id,'oidc'); RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER account_oidc_link_state AFTER INSERT OR DELETE ON account_oidc_links
 FOR EACH ROW EXECUTE FUNCTION grant_account_oidc_link_state();

ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
 CHECK(scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip','oidc_global','oidc_ip'));

-- +goose Down
DROP TRIGGER account_oidc_link_state ON account_oidc_links;
DROP FUNCTION grant_account_oidc_link_state();
DROP TABLE account_oidc_links;
ALTER TABLE account_oidc_attempts DROP CONSTRAINT account_oidc_material;
ALTER TABLE account_oidc_attempts DROP COLUMN correlation_hash, DROP COLUMN initiating_session_id,
 DROP COLUMN nonce, DROP COLUMN pkce_verifier, DROP COLUMN goal, DROP COLUMN security_snapshot;
DELETE FROM account_admission_buckets WHERE scope IN ('fresh_global','fresh_ip','oidc_global','oidc_ip');
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
 CHECK(scope IN ('preauth_global','preauth_ip','login_global','login_ip'));
