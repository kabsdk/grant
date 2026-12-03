-- +goose Up
-- IPv6 clients are also counted per /48 (accounts.clientBudget): one
-- attacker with a free /48 is 65,536 /64s, and per /64 alone would count as
-- that many clients.
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','preauth_net','login_global','login_ip','login_net',
        'fresh_global','fresh_ip','fresh_net','oidc_global','oidc_ip','oidc_net','mail_user',
        'recovery_global','recovery_ip','recovery_net','recovery_identifier','service_request'));

-- +goose Down
DELETE FROM account_admission_buckets WHERE scope IN ('preauth_net','login_net','fresh_net','oidc_net','recovery_net');
ALTER TABLE account_admission_buckets DROP CONSTRAINT account_admission_buckets_scope_check;
ALTER TABLE account_admission_buckets ADD CONSTRAINT account_admission_buckets_scope_check
    CHECK (scope IN ('preauth_global','preauth_ip','login_global','login_ip','fresh_global','fresh_ip',
        'oidc_global','oidc_ip','mail_user','recovery_global','recovery_ip','recovery_identifier','service_request'));
