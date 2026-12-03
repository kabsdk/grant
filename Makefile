SHELL := /bin/sh
COMPOSE := docker compose -f examples/compose.yaml

.PHONY: up up-empty down reset logs admin-token revoke-admin-token ldap-plan \
	test test-account-password test-account-browser test-compose docs-check

# The example stack; see https://kabsdk.github.io/grant/#try.
up:  ## start it with the demo data, rebuilding Grant if the code changed
	$(COMPOSE) up -d --build --remove-orphans

up-empty:  ## start it without the demo data
	$(COMPOSE) up -d --build --remove-orphans grant

down:  ## stop it, keeping all data
	$(COMPOSE) down --remove-orphans

reset:  ## stop it and delete all of its data
	$(COMPOSE) down --volumes --remove-orphans

logs:
	$(COMPOSE) logs --follow grant

admin-token:  ## a 24-hour administrator API token
	$(COMPOSE) exec grant grant admin create-token

revoke-admin-token:
	$(COMPOSE) exec grant grant admin revoke-token

ldap-plan:  ## what the next LDAP sync would change
	$(COMPOSE) exec grant grant ldap plan

# Tests; each uses its own throwaway containers, never the example stack.
test:  ## the Go suite against fresh PostgreSQL and OpenLDAP
	bash test/account-security.sh

test-account-password:  ## people's passwords against a fresh 389 DS
	bash test/account-password.sh

docs-check:  ## every local link and anchor in the documentation
	python3 -I test/docs-links.py

test-account-browser:  ## every selfservice flow in Chromium
	"$${GRANT_BROWSER_PYTHON:-python3}" test/e2e/account-browser.py

test-compose:  ## the example stack itself, in an isolated copy
	bash test/compose.sh
