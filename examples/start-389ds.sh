#!/bin/bash
# Runs the demo's directory: starts 389 DS, creates its suffix, then prepares it
# for Grant with the script an installation uses. Starting again changes nothing.
set -euo pipefail

rm -f /tmp/prepared

/usr/libexec/dirsrv/dscontainer -r &
server=$!
trap 'kill -TERM "$server"; wait "$server"; exit 0' TERM

until ldapwhoami -x -H ldapi://%2Fdata%2Frun%2Fslapd-localhost.socket \
  -D 'cn=Directory Manager' -w "$DS_DM_PASSWORD" >/dev/null 2>&1; do
  kill -0 "$server"
  sleep 1
done

dsconf=(dsconf --binddn 'cn=Directory Manager' --bindpw "$DS_DM_PASSWORD" localhost backend)
"${dsconf[@]}" suffix get demo >/dev/null 2>&1 ||
  "${dsconf[@]}" create --suffix "$LDAP_SUFFIX" --be-name demo --create-suffix

LDAP_ADMIN_PASSWORD=$DS_DM_PASSWORD /prepare-389ds.sh --apply

# The container's health check waits for this file.
touch /tmp/prepared
wait "$server"
