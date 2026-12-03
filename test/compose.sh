#!/usr/bin/env bash
# Tests the example stack (examples/compose.yaml) in an isolated copy: its own
# Compose project, volumes and random ports, removed afterwards. Your own
# example stack is never touched. Email goes only to that copy's Mailpit.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d /tmp/grant-compose.XXXXXX)
project="grant-compose-$(basename "$work" | cut -d. -f2 | tr '[:upper:]' '[:lower:]')"
touch "$work/empty.env"

# Random free ports. The two web ports must be known in advance, because
# Grant's selfservice origin contains its port.
read -r GRANT_MANAGEMENT_PORT GRANT_SELFSERVICE_PORT < <(python3 -c '
import socket
a, b = socket.socket(), socket.socket()
a.bind(("127.0.0.1", 0)); b.bind(("127.0.0.1", 0))
print(a.getsockname()[1], b.getsockname()[1])')
# Render a private copy for tests, keeping test-only image names and random
# host ports out of the demo. Container ports stay at 8080 and 8081.
docker compose -p "$project" --env-file "$work/empty.env" \
  -f "$PWD/examples/compose.yaml" config --format json > "$work/compose.json"
python3 - "$work" "$project" "$GRANT_MANAGEMENT_PORT" "$GRANT_SELFSERVICE_PORT" <<'PYTHON'
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

work, project, management, public = sys.argv[1:]
work = Path(work)
model = json.loads((work / "compose.json").read_text())
assert urlsplit(model["services"]["grant"]["environment"]["GRANT_DATABASE_URL"]).hostname == "postgres", "Tests require the disposable Compose database"
settings = work / "examples/grant.yaml"
settings.parent.mkdir()
for name in ("grant", "seed"):
    service = model["services"][name]
    service["image"] = "grant:compose-test-" + project
    for mount in service["volumes"]:
        if mount["target"] == "/etc/grant/grant.yaml":
            source = Path(mount["source"])
            settings.write_text(source.read_text().replace("http://localhost:8080", "http://localhost:" + management)
                                .replace("http://127.0.0.1:8081", "http://127.0.0.1:" + public))
            mount["source"] = str(settings)
for port in model["services"]["grant"]["ports"]:
    port["published"] = management if port["target"] == 8080 else public
mailpit = model["services"]["mailpit"]
mailpit["ports"][0]["published"] = "0"
mailpit["ports"].append({"target": 1025, "published": "0", "host_ip": "127.0.0.1", "protocol": "tcp"})
(work / "compose.json").write_text(json.dumps(model))
PYTHON
compose=(docker compose -p "$project" --env-file "$work/empty.env" -f "$work/compose.json")

cleanup() {
  local status=$?
  trap - EXIT
  if [[ $status != 0 ]]; then
    if [[ -f "$work/second-up.log" ]]; then cat "$work/second-up.log" >&2; fi
    "${compose[@]}" logs --tail=35 >&2 || true
  fi
  "${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

# Compose wait only discovers running containers. A repeat seed can finish
# before it is listed, so include exited containers and wait by their ID.
wait_seed() {
  local container status
  container=$("${compose[@]}" ps --all --quiet seed) || return
  if [[ -z "$container" ]]; then
    echo "The seed container was not created." >&2
    return 1
  fi
  status=$(docker wait "$container") || return
  if [[ "$status" != 0 ]]; then
    echo "The seed container exited with status $status." >&2
    return 1
  fi
}

# journey MODE: checks the running stack; see test/e2e/compose-journey.py.
journey() {
  python3 test/e2e/compose-journey.py "$1" "$project" \
    "$("${compose[@]}" ps -q postgres)" "$("${compose[@]}" ps -q mailpit)" "$("${compose[@]}" ps -q grant)" \
    "$("${compose[@]}" port grant 8080)" "$("${compose[@]}" port grant 8081)" \
    "$("${compose[@]}" port mailpit 1025)" "$("${compose[@]}" port mailpit 8025)"
}

echo "First start: everything is created and the demo seeded."
"${compose[@]}" config --quiet
"${compose[@]}" up -d --build
wait_seed
journey fresh

echo "A root owner changes the password rules; Grant applies them to LDAP by itself."
token=$("${compose[@]}" exec -T grant grant admin create-token --name compose-rules | sed -n 's/^GRANT_API_TOKEN=//p')
rules() {
  curl --fail --silent --show-error --header "Authorization: Bearer $token" "$@" \
    "http://localhost:$GRANT_MANAGEMENT_PORT/api/v1/password-rules"
}
rules_applied() {
  for _ in $(seq 30); do
    rules | jq -e --argjson revision "$1" '.revision == $revision and .ldap_status == "applied"' >/dev/null && return 0
    sleep 1
  done
  echo "Grant did not apply password rules revision $1." >&2
  return 1
}
change_history() {
  rules --request PATCH --header 'Content-Type: application/merge-patch+json' \
    --header "If-Match: \"password_rules-$1\"" --data "{\"history_count\":$2}" >/dev/null
}
read -r revision history < <(rules | jq -r '"\(.revision) \(.history_count)"')
change_history "$revision" "$((history + 1))"
rules_applied "$((revision + 1))"
change_history "$((revision + 1))" "$history"
rules_applied "$((revision + 2))"
"${compose[@]}" exec -T grant grant admin revoke-token >/dev/null

echo "A second plain up reuses every container and image, and keeps all data."
services=(postgres 389ds mailpit grant)
"${compose[@]}" ps -q "${services[@]}" | sort > "$work/before"
"${compose[@]}" up -d > "$work/second-up.log" 2>&1
wait_seed
"${compose[@]}" ps -q "${services[@]}" | sort > "$work/after"
cmp "$work/before" "$work/after"
if grep -q -E 'Building|Pulling' "$work/second-up.log"; then
  echo "The second up rebuilt or pulled images." >&2
  exit 1
fi
journey preserved

if [[ -n ${GRANT_BROWSER_PYTHON:-} ]]; then
  echo "Real Chromium forms against both sites."
  "$GRANT_BROWSER_PYTHON" test/e2e/compose-browser.py "$project" "$("${compose[@]}" ps -q postgres)" \
    "http://127.0.0.1:$GRANT_SELFSERVICE_PORT" "http://localhost:$GRANT_MANAGEMENT_PORT"
fi

echo "A Grant that already has people is never seeded."
"${compose[@]}" run --rm --no-deps seed > "$work/existing.log"
grep -q 'Grant already has people' "$work/existing.log"
journey preserved

echo "The seed leaves an administrator token someone else holds alone."
"${compose[@]}" exec -T grant grant admin create-token --name someone-else >/dev/null
"${compose[@]}" run --rm --no-deps seed > "$work/token.log" 2>&1
grep -q 'Not seeding' "$work/token.log"
"${compose[@]}" exec -T grant grant admin revoke-token >/dev/null

echo "Grant stops cleanly, and down then up keeps all data."
"${compose[@]}" stop grant
if [[ $(docker inspect --format '{{.State.ExitCode}}' "$("${compose[@]}" ps -aq grant)") != 0 ]]; then
  echo "Grant did not shut down cleanly." >&2
  exit 1
fi
"${compose[@]}" down
"${compose[@]}" up -d
wait_seed
journey preserved

echo "A reset removes every volume, and the next start seeds again."
"${compose[@]}" down --volumes --remove-orphans
for volume in postgres directory mail; do
  if docker volume inspect "${project}_$volume" >/dev/null 2>&1; then
    echo "The reset left a volume behind: $volume" >&2
    exit 1
  fi
done
"${compose[@]}" up -d
wait_seed
journey reseeded

echo "Starting only Grant and its dependencies leaves an empty Grant; a later full start seeds it."
"${compose[@]}" down --volumes --remove-orphans
"${compose[@]}" up -d grant
journey empty
"${compose[@]}" up -d
wait_seed
journey reseeded

echo "PASS: the example stack starts, seeds once, keeps data across restarts and down/up, resets, starts empty on request, and keeps its sites, credentials and email capture apart."
