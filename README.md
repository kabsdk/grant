# Grant

[![Checks](https://github.com/kabsdk/grant/actions/workflows/checks.yml/badge.svg)](https://github.com/kabsdk/grant/actions/workflows/checks.yml)
[![Release](https://img.shields.io/github/v/release/kabsdk/grant)](https://github.com/kabsdk/grant/releases/latest)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![Documentation](https://img.shields.io/badge/docs-kabsdk.github.io%2Fgrant-1a5fc2)](https://kabsdk.github.io/grant/)

**Access management in front of the LDAP directory your applications already use.** Owners decide who gets
access, people ask for it in a web UI, and Grant publishes the resulting users and groups to the directory, where
your applications keep signing people in and checking their groups. Grant records who changed what and why, and
gives every user a Linux UID that is never reused.

**[Read the documentation →](https://kabsdk.github.io/grant/)**

## What you get

- **Requests and approvals**: people ask for access in My account, and the owners of what they ask for approve it,
  with as many approvers as you require.
- **Owners per area**: domains put each part of the catalog under the people responsible for it, and delegations
  hand out single tasks, such as approving Chat requests, without ownership.
- **Groups computed for you**: roles bundle groups and groups include groups, and Grant writes every effective member
  straight into each LDAP group, so applications need no nested-group support.
- **One switch for leavers**: disabling someone ends their Grant sessions at once and takes every group away at the
  next sync.
- **Self-service**: people keep their own name, email and password, and reset a forgotten password through their
  confirmed mailbox, unless a group turns that off for them.
- **A full history** of who changed what, when, through which interface, and who approved it.

Management, the REST API and My account offer the same actions with the same checks, from one container beside
PostgreSQL.

## Who it is for

A team whose applications already sign people in through LDAP, and who want requests, approvals, owners and a
history in front of the directory. Grant isn't a single sign-on provider and configures no application, and data
goes one way: from Grant to the directory. My account, where people set their passwords, needs 389 Directory Server;
with OpenLDAP, Grant publishes users and groups only.

## Try it

From a checkout, with Docker Compose:

```sh
docker compose -f examples/compose.yaml up -d --build
```

This starts Grant with PostgreSQL, 389 Directory Server, a mail capture and demo data.
[Try it locally](https://kabsdk.github.io/grant/#try) says what to do next, and
[Getting started](https://kabsdk.github.io/grant/#start) installs Grant for real.

## Requirements

- Docker on Linux amd64.
- PostgreSQL 18 or later.
- 389 Directory Server; OpenLDAP for publishing users and groups only.
- An SMTP relay, for My account.

## Documentation

| | |
| --- | --- |
| [kabsdk.github.io/grant](https://kabsdk.github.io/grant/) | The manual: how access works, security model, getting started, use, operation, reference |
| [documentation/openapi.yaml](documentation/openapi.yaml) | Every endpoint and field of the REST API |
| [CHANGELOG.md](CHANGELOG.md) | What each release changed |

## Contributing and security

Bug reports and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test. Please
report security problems privately, as [SECURITY.md](SECURITY.md) describes.

## Licence

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). The image also carries the licences of the
third-party software it contains, in `/usr/share/doc/grant/`.
