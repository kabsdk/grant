#!/usr/bin/env bash
# Isolated PostgreSQL/LDAP evidence; never resets the demo or review volumes.
set -euo pipefail
cd "$(dirname "$0")/.."
account_test_work="$(mktemp -d /tmp/grant-account-security.XXXXXX)"
account_test_postgres=""
account_test_ldap=""
cleanup() {
  if [[ -n "$account_test_ldap" ]]; then docker stop "$account_test_ldap" >/dev/null 2>&1 || true; fi
  if [[ -n "$account_test_postgres" ]]; then docker stop "$account_test_postgres" >/dev/null 2>&1 || true; fi
  rm -rf "$account_test_work"
}
trap cleanup EXIT
account_test_suffix="${account_test_work##*.}"
account_test_postgres="$(docker run --pull=never --rm -d --name "grant-account-pg-$account_test_suffix" \
  -e POSTGRES_DB=grant_account_security_test -e POSTGRES_USER=grant_test -e POSTGRES_PASSWORD=grant_test_only \
  -p 127.0.0.1::5432 postgres:18)"
account_test_ldap="$(docker run --pull=never --rm -d --name "grant-account-ldap-$account_test_suffix" \
  -e LDAP_ROOT=dc=grant,dc=test -e LDAP_ADMIN_USERNAME=admin -e LDAP_ADMIN_PASSWORD=grant_ldap_test_only \
  -e LDAP_ALLOW_ANON_BINDING=no -e LDAP_EXTRA_SCHEMAS=cosine,inetorgperson,rfc2307bis,grant \
  -v "$PWD/scripts/ldap/rfc2307bis.ldif:/opt/bitnami/openldap/etc/schema/rfc2307bis.ldif:ro" \
  -v "$PWD/test/fixtures/openldap/grant.ldif:/opt/bitnami/openldap/etc/schema/grant.ldif:ro" \
  -v "$PWD/test/fixtures/openldap/tree:/ldifs:ro" -p 127.0.0.1::1389 \
  ghcr.io/genesary/openldap:2.6.15-debian-13)"
account_test_ready=false
for ((attempt=0; attempt<60; attempt++)); do
  if docker exec "$account_test_postgres" pg_isready -U grant_test -d grant_account_security_test >/dev/null 2>&1 && \
      docker exec "$account_test_ldap" ldapsearch -x -H ldap://127.0.0.1:1389 \
        -D cn=admin,dc=grant,dc=test -w grant_ldap_test_only -b dc=grant,dc=test -s base '(objectClass=*)' dn >/dev/null 2>&1; then
    account_test_ready=true
    break
  fi
  sleep 1
done
if [[ "$account_test_ready" != true ]]; then
  echo 'Disposable PostgreSQL/LDAP did not become ready.' >&2
  exit 1
fi
account_test_pg_port="$(docker port "$account_test_postgres" 5432/tcp | cut -d: -f2)"
account_test_ldap_port="$(docker port "$account_test_ldap" 1389/tcp | cut -d: -f2)"
export GRANT_TEST_DATABASE_URL="postgres://grant_test:grant_test_only@127.0.0.1:$account_test_pg_port/grant_account_security_test?sslmode=disable"
export GRANT_TEST_LDAP_URL="ldap://127.0.0.1:$account_test_ldap_port"
export GRANT_TEST_LDAP_BIND_DN='cn=admin,dc=grant,dc=test'
export GRANT_TEST_LDAP_BIND_PASSWORD='grant_ldap_test_only'
export GRANT_TEST_LDAP_USERS_BASE_DN='ou=people,dc=grant,dc=test'
export GRANT_TEST_LDAP_SERVICE_ACCOUNTS_BASE_DN='ou=system,dc=grant,dc=test'
export GRANT_TEST_LDAP_GROUPS_BASE_DN='ou=groups,dc=grant,dc=test'
export GRANT_REQUIRE_INTEGRATION=1
go test -count=1 "$@" ./...
