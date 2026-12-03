#!/bin/sh
# Fills an empty Grant with the demo: Alice, Dave, Chat and Dave's request for it.
# Each file in data/ is a real API request body, so this is also a small example
# of scripting Grant. https://kabsdk.github.io/grant/#example explains what they create.
set -eu

api=http://grant:8080/api/v1

# A temporary administrator token, revoked however this script ends. Grant allows
# one at a time, so failing here usually means someone else holds it.
token=$(grant admin create-token --name demo-seed | sed -n 's/^GRANT_API_TOKEN=//p')
if [ -z "$token" ]; then
  echo "Could not get an administrator token; one may be active. Not seeding."
  exit 0
fi
trap 'grant admin revoke-token >/dev/null' EXIT

# Never mix the demo into someone's data: seed only a Grant where nobody but the
# administrator exists yet. This is also why later starts do nothing.
if curl --fail --silent --show-error --header "Authorization: Bearer $token" "$api/users" |
  grep -o '"username":"[^"]*"' | grep -q -v '"username":"administrator"'; then
  echo "Grant already has people; not seeding."
  exit 0
fi

# create PATH FILE sends a file from data/ to a collection.
create() {
  curl --fail-with-body --silent --show-error --output /dev/null \
    --header "Authorization: Bearer $token" --header 'Content-Type: application/json' \
    --header "Idempotency-Key: demo-$2" --data-binary "@/data/$2" "$api$1"
  echo "Created $2"
}

# link PATH adds a relationship.
link() {
  curl --fail-with-body --silent --show-error --output /dev/null --request PUT \
    --header "Authorization: Bearer $token" "$api$1"
  echo "Linked $1"
}

create /users alice.json
create /users dave.json
link /users/alice/owned-domains/
create /domains chat-domain.json
create /groups chat-group.json
create /roles chat-role.json
link /roles/r_chat_user/granted-groups/g_chat_user
create /services chat-service.json
link /services/chat/roles/r_chat_user
create /access-requests chat-request.json

echo "Demo seeded. Sign in with the links in Mailpit."
