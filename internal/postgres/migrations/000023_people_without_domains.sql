-- +goose Up
-- People don't belong to a domain: only root owners, and whoever they give
-- "manage users" in the root domain, create and change them. A service
-- account still belongs to a domain, because that decides who may see its
-- password.
ALTER TABLE users ALTER COLUMN domain_id DROP DEFAULT, ALTER COLUMN domain_id DROP NOT NULL;
-- The break-glass administrator is a person too; its protection is paused
-- only for this.
ALTER TABLE users DISABLE TRIGGER users_protect_break_glass;
UPDATE users SET domain_id = NULL WHERE kind = 'person';
ALTER TABLE users ENABLE TRIGGER users_protect_break_glass;
ALTER TABLE users ADD CONSTRAINT users_domain_only_for_service_accounts
    CHECK ((kind = 'service') = (domain_id IS NOT NULL));

-- "Manage users" below the root no longer gives anything, so it is taken out
-- of those delegations, and a delegation that gave only that ends.
UPDATE delegations SET ended_at = transaction_timestamp()
WHERE ended_at IS NULL AND domain_id <> '00000000-0000-7000-8000-000000000000' AND actions = ARRAY['manage_users'];
UPDATE delegations SET actions = array_remove(actions, 'manage_users')
WHERE domain_id <> '00000000-0000-7000-8000-000000000000' AND 'manage_users' = ANY (actions) AND cardinality(actions) > 1;
ALTER TABLE delegations ADD CONSTRAINT delegations_manage_users_only_at_the_root
    CHECK (ended_at IS NOT NULL OR NOT 'manage_users' = ANY (actions) OR domain_id = '00000000-0000-7000-8000-000000000000');

-- +goose Down
ALTER TABLE delegations DROP CONSTRAINT delegations_manage_users_only_at_the_root;
ALTER TABLE users DROP CONSTRAINT users_domain_only_for_service_accounts;
ALTER TABLE users DISABLE TRIGGER users_protect_break_glass;
UPDATE users SET domain_id = '00000000-0000-7000-8000-000000000000' WHERE domain_id IS NULL;
ALTER TABLE users ENABLE TRIGGER users_protect_break_glass;
ALTER TABLE users ALTER COLUMN domain_id SET NOT NULL,
    ALTER COLUMN domain_id SET DEFAULT '00000000-0000-7000-8000-000000000000';
