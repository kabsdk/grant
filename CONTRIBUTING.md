# Contributing to Grant

Bug reports, fixes and ideas are welcome. For anything larger than a fix, open
an issue first: say what you want to change and why. Report security problems
privately, as [SECURITY.md](SECURITY.md) describes.

This page is for people changing Grant: how the code is laid out, how to run it
and test it, and the rules that keep it consistent.

## Getting started

```sh
docker compose -f examples/compose.yaml up -d --build
```

The [demo](https://kabsdk.github.io/grant/#try) runs Grant with PostgreSQL 18, 389 DS,
Mailpit and demo data. Repeat the command after code changes to rebuild Grant.
Make is optional for running the demo; the test shortcuts below use it.

The module needs Go 1.26, which `golang.org/x/crypto` requires; releases are
built with the Go version in the `Dockerfile`. The image runs one `grant`
process as an unprivileged user, with migrations, templates and assets built
in.

## Where things are

| Path | What it holds |
| --- | --- |
| `cmd/grant` | Startup and the command line |
| `internal/config` | Reading and checking `grant.yaml` |
| `internal/application` | Business rules, authorization and history for management and the API |
| `internal/change` | History events and the entities each one names |
| `internal/identity`, `internal/groups`, `internal/roles`, `internal/services` | The catalog's types |
| `internal/httpapi`, `internal/httpui` | The REST API and the management site |
| `internal/accounts` | My account's actions: sessions, profile, email, passwords, recovery |
| `internal/accounthttp` | My account's pages |
| `internal/accountprotocol` | My account's requests and results, and their input rules |
| `internal/accountconfig` | My account's settings |
| `internal/accountmail` | Account email: the queue, the texts and SMTP |
| `internal/accountstate` | Security state both sites share: versions, sign-in locks, known browsers |
| `internal/personpassword`, `internal/profile` | Rules for people's passwords, and for names and other text |
| `internal/passwordkey` | Encryption of service-account passwords |
| `internal/ldapreconcile` | LDAP sync and writing people's passwords |
| `internal/signin` | LDAP and OIDC sign-in |
| `internal/listen` | Listeners, TLS and trusted proxies |
| `internal/postgres` | Migrations, the schema check and database helpers |
| `internal/clock` | The time zone both sites and mail show times in |
| `internal/buildinfo` | The version a binary was built as |
| `internal/testenv` | Whether an integration test without its database skips or fails |
| `scripts/ldap/prepare-389ds.sh` | Standalone directory preparation with embedded LDIF |
| `scripts/ldap/rfc2307bis.ldif` | The schema an OpenLDAP directory loads instead of `nis` |
| `web` | Templates, stylesheet and scripts |
| `website` | The manual |
| `documentation/openapi.yaml` | The REST API's specification |
| `examples` | The demo |
| `test` | Test runners that need containers, and end-to-end journeys |

Directory preparation lives under `scripts/ldap`. Each backend owns one
self-contained script; a future OpenLDAP helper belongs alongside
`prepare-389ds.sh`. The demo uses the same preparation as an installation. Keep
server provisioning independent of the Grant binary and configuration parser.

## How a change flows

The management site, the API, My account and the command line are thin adapters.
They read the input, note who is acting and how, and call a command. Management
calls `internal/application`; My account calls only `internal/accounts`, which
takes the person from the session.

Each command runs in one PostgreSQL transaction: it locks what it decides about,
checks authority, changes state, records the history event and commits. So a
change can never happen without its history entry.

A few rules keep this safe:

- **Lock order.** A command that locks several kinds of rows locks them in this
  order: domain, user, group, role, service. Keep to it, and add a concurrency
  test for new commands that lock more than one kind.
- **The database is the last guard.** Constraints and triggers reject what must
  never happen, such as a reused UID or a service account owning the root, even
  if a new adapter forgets a check.
- **Edits name their version.** Editable resources have revisions, exposed as
  `ETag` and `If-Match`.
- **Creates are idempotent.** An `Idempotency-Key` and the response are kept for
  24 hours.

Effective groups are computed with recursive SQL from memberships, role
assignments and includes, and are never stored. The LDAP sync reads the same
result, plans every change, then applies it, under a PostgreSQL lock so only one
process syncs at a time.

## Tests

| Command | Runs |
| --- | --- |
| `make test` | The whole Go suite in fresh PostgreSQL and OpenLDAP containers |
| `make test-account-password` | Passwords, standalone preparation preview/idempotency, and disabled-account binds against a throwaway 389 DS |
| `make test-account-browser` | Every My account flow in Chromium |
| `make test-compose` | The demo, in an isolated copy |
| `make docs-check` | Every local link and anchor in the documentation |

`make test` makes a missing test database an error rather than a skip, so the
suite can't pass while silently leaving out its database tests. Plain
`go test ./...` runs only the unit tests. Integration tests create and drop
their own databases, and refuse any database whose name doesn't end in `_test`.

Two tests keep `documentation/openapi.yaml` honest: one compares it with the
API's routes, the other checks every response against it. Change the
specification with any route or response.

The browser tests need Python with Playwright and Chromium:

```sh
python3 -m venv /tmp/grant-browser-check
/tmp/grant-browser-check/bin/pip install -r test/e2e/requirements.txt
/tmp/grant-browser-check/bin/playwright install --with-deps chromium --only-shell
GRANT_BROWSER_PYTHON=/tmp/grant-browser-check/bin/python make test-account-browser
```

The Go, native-password and account-browser runners require their database and
directory images to be present locally. Pull them before those tests:

```sh
docker pull postgres:18
docker pull ghcr.io/genesary/openldap:2.6.15-debian-13
docker pull quay.io/389ds/dirsrv:c9s
```

The Compose runner builds Grant and can pull missing dependency images; it
needs `curl` and `jq` on the host. Set `GRANT_BROWSER_PYTHON` as above when
running `make test-compose` to include its Chromium checks.

The native-password runner uses an Alpine container for the Bash preparation
script. It can pull `alpine:3.24` if missing and installs Bash and LDAP clients
at startup, which needs access to Alpine's package repository.

Tests never send real email: they use a local capture that accepts only
`@example.test` addresses and never forwards. See [AGENTS.md](AGENTS.md).

Continuous integration (`.github/workflows/checks.yml`) runs all of the above,
plus `gofmt`, `go vet`, `staticcheck` and `govulncheck`, on every pull request.

## Releases

Add each change to `## Unreleased` in `CHANGELOG.md` as it is made, and what
an operator must do before or after upgrading to its **Upgrade notes**. To
release, rename the section `## vX.Y.Z` and push the tag `vX.Y.Z` on the
default branch. The release workflow runs every CI check, publishes
`ghcr.io/kabsdk/grant:vX.Y.Z` for Linux amd64, checks that it can be pulled
without credentials, and publishes the changelog's section as the GitHub
release. Its summary gives the image's digest.

Workflow actions are pinned to commits, with the version in a comment, and the
Dockerfile's base images to digests. Dependabot proposes updates to them, the
Go modules and the demo's images every week; a weekly workflow runs
`govulncheck` on `main`. To update an action by hand, find the commit with
`git ls-remote --tags https://github.com/actions/checkout v4.4.0`.

## Writing documentation

- The manual is one page, `website/index.html`, which GitHub Pages publishes
  from `main`. The README says why Grant exists and points to it.
- Each topic has one home in the manual; elsewhere, write one sentence and
  link to its section.
- Show a real example, then say what to notice in it ("In this example:").
- Use Alice, Dave and Chat, `example.org` for deployments and `example.test` for
  local mail.
- Say what happens and what to do, in short sentences. Leave out internal
  mechanics, design history and dates.
- Call the public site **My account**; `selfservice_ui` is its configuration.
- Show commands as run from the deployment directory, inside the container:
  `docker exec grant grant ...`. The demo uses
  `docker compose -f examples/compose.yaml exec grant grant ...`.
- `make docs-check` checks every local link, the manual's anchors and every
  link to the manual, and a test checks that the manual's `grant.yaml` is one
  Grant accepts; CI runs both.

## Migrations

Migrations live in `internal/postgres/migrations` and run in number order when
`grant serve` starts. Add a new numbered file; never edit one that may already
have run somewhere. A migration that can't convert some data should name it and
stop without changing anything.

## Before you send a change

1. Put the rule in `internal/application` (or `internal/accounts`), not only in
   a page or handler.
2. Check authority and record history inside the command's transaction.
3. Guard what must never happen in the database too.
4. Update `documentation/openapi.yaml` and the manual's section that covers it.
5. Run `make test`, `go vet ./...` and `gofmt -l .`.

## Pull requests

`main` is protected: a change lands only through a pull request whose CI checks
pass on a branch up to date with `main`, merged by squash or rebase, so the
history stays linear. Nothing is pushed to `main` directly, and it is never
force-pushed or deleted.

Grant is under the Apache License 2.0. By contributing, you agree that your
contribution is licensed under it too.
