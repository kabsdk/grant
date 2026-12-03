#!/usr/bin/env bash
# Native person-password writes against a disposable upstream 389 DS.
set -euo pipefail
cd "$(dirname "$0")/.."
native_work="$(mktemp -d /tmp/grant-native-password.XXXXXX)"
native_name="grant-native-${native_work##*.}"
native_container=""
native_prepare_container=""
cleanup(){
  if [[ -n "$native_prepare_container" ]];then docker rm -f "$native_prepare_container" >/dev/null 2>&1 || true;fi
  if [[ -n "$native_container" ]];then docker rm -f -v "$native_container" >/dev/null 2>&1 || true;fi
  rm -rf "$native_work"
}
trap cleanup EXIT
for native_transport in plain tls; do
native_container="$(docker run --pull=never --detach --rm --user 0:0 --hostname localhost --name "$native_name" \
 -e DS_DM_PASSWORD=grant-spike-directory-manager-only -e DS_SUFFIX_NAME=dc=account-spike,dc=test -e DS_MEMORY_PERCENTAGE=5 \
 -v /data \
 -p 127.0.0.1::3636 -p 127.0.0.1::3389 quay.io/389ds/dirsrv:c9s)"
native_ready=false
for ((attempt=0;attempt<60;attempt++));do
 if docker exec -i "$native_container" python3 - >/dev/null 2>&1 <<'PY'
import ldap,os
c=ldap.initialize('ldaps://localhost:3636')
c.set_option(ldap.OPT_NETWORK_TIMEOUT,1);c.set_option(ldap.OPT_TIMEOUT,1)
c.set_option(ldap.OPT_X_TLS_CACERTFILE,'/data/config/ca.crt');c.set_option(ldap.OPT_X_TLS_REQUIRE_CERT,ldap.OPT_X_TLS_DEMAND);c.set_option(ldap.OPT_X_TLS_NEWCTX,0)
c.simple_bind_s('cn=Directory Manager',os.environ['DS_DM_PASSWORD']);c.unbind_s()
PY
 then native_ready=true;break;fi
 sleep 1
done
[[ "$native_ready" == true ]] || { echo 'Disposable native directory not ready.' >&2;exit 1; }
native_prepare_container="$(docker run --detach --rm --hostname localhost --volumes-from "$native_container" \
 -v "$PWD/scripts/ldap/prepare-389ds.sh:/prepare-389ds.sh:ro" \
 --entrypoint sleep alpine:3.24 infinity)"
docker exec "$native_prepare_container" apk add --no-cache bash openldap-clients
docker exec -i -e GRANT_389DS_FIXTURE=disposable "$native_container" python3 - \
 < test/fixtures/389ds-setup.py > "$native_work/setup.txt"
docker cp "$native_container:/data/config/ca.crt" "$native_work/ca.crt" >/dev/null
native_port="$(docker port "$native_container" 3636/tcp | cut -d: -f2)"
export GRANT_NATIVE_PASSWORD_FIXTURE=disposable
export GRANT_NATIVE_TEST_LDAP_URL="ldaps://localhost:$native_port"
export GRANT_NATIVE_TEST_CA="$native_work/ca.crt"
export GRANT_NATIVE_TEST_CONTAINER="$native_container"
export GRANT_NATIVE_PREPARE_CONTAINER="$native_prepare_container"
if [[ "$native_transport" == plain ]]; then
  native_port="$(docker port "$native_container" 3389/tcp | cut -d: -f2)"
  export GRANT_NATIVE_TEST_LDAP_URL="ldap://localhost:$native_port"
  export GRANT_NATIVE_TEST_CA=""
fi
echo "Checking LDAPI preparation, then Grant password operations and account locks over $native_transport LDAP."
GRANT_NATIVE_TEST_POLICY_DN="$(sed -n 's/^POLICY_DN=//p' "$native_work/setup.txt")"
export GRANT_NATIVE_TEST_POLICY_DN
go test -count=1 -race ./internal/ldapreconcile -run '^Test(NativePersonPassword389DS|PreparedDirectoryAndAccountLock389DS)$'
docker rm -f "$native_prepare_container" >/dev/null
native_prepare_container=""
docker rm -f -v "$native_container" >/dev/null
native_container=""
done
