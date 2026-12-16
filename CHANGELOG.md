# Changelog

What each release of Grant changes.

## v0.2.3

### Changes

- With single sign-on, management counts a sign-in at the provider from the last
  10 minutes before it shows a service account's password or does anything else
  that needs a recent one; until now it always asked again, unless `force_login`
  was set. The ID token's `auth_time` says when that was.
- When it was longer ago, Grant asks the provider for a sign-in from the last 10
  minutes (`max_age=600`) instead of a new one whatever it remembers, which some
  providers never completed (Authelia up to 4.39.28: "Failed to confirm your
  identity"). `force_login` still asks for a new one at every sign-in.
- Built with Go 1.27.5 and go-jose 4.1.6, which fix published vulnerabilities in
  the versions before.

## v0.2.2

### Changes

- My account shows a person's name as it is, with the surname in a row of its
  own, instead of adding the surname to a name that already holds it.
- Saving a name someone else changed meanwhile says so once, by the fields,
  with the saved name and surname apart.
- The manual no longer mentions the limit on removals per sync that v0.2.0
  removed, and says that a request can need from 1 to 5 approvals; so does the
  README.

## v0.2.1

### Changes

- My account with single sign-on no longer says "Your account is temporarily
  unavailable" on every sign-in page once a sign-in through the provider was
  begun more than 10 minutes earlier. Upgrading clears it.

## v0.2.0

### Changes

- Management and My account have a new look; what each page shows and does is
  the same unless listed here.
- Access can have a last day. It ends by itself soon after, and people get a
  reminder 14 days and 1 day before; they can ask to keep it longer.
- Services in My account offer roles people can ask for, limited to some groups
  if you like (**Who can ask in My account**). Requests and decisions are emailed to the
  nearest people who may decide them, and to the person who asked.
- The sync has no removal limit: a run makes every change Grant's data calls
  for, however many, and is degraded only when something fails. Grant doesn't
  start while `grant.yaml` sets `ldap.sync.max_removals_per_run`; delete it.
- **Sync now** on **System → Directory sync** starts a run at once, or when the
  one going finishes. Before a first sync deletes what it found, the list marks
  entries of people in Grant, whose directory passwords go with them.
- Changing the directory, its bases or the attributes entries are named by stops
  the sync until a root owner agrees again.
- A database older than the directory, as after restoring a backup, stops the
  sync until a root owner chooses **Sync from this database**. Each run that
  changes the directory counts itself on the sign-in timing entry.
- Seeing a service account's password, making an API token or a reset link,
  changing owners or delegations, allowing or unlinking single sign-on and
  agreeing to what the sync deletes need a sign-in from the last 10 minutes; management
  asks again otherwise. API tokens aren't asked.
- History says what an update changed, from what to what. Email addresses and
  Linux account details show only to those who manage people.
- Nobody but a root owner gives access to themself, even where they manage the
  members; a root owner's is marked in history.
- OpenLDAP: `ldap.account_lock_attribute: pwdAccountLockedTime` locks disabled
  people with `ppolicy`. The schema is checked before Grant writes.
- `posix_defaults` sets home base and shells; `reserved_usernames` adds names to
  the system accounts Grant refuses.
- Email is retried until it expires, and each failed attempt is logged with the
  relay's answer. `selfservice_ui.mail.organization` names your organisation in
  mail, which no longer names Grant.
- Management's sign-in now locks like My account's, with a known-browser
  cookie and a limit per visitor address; behind a proxy, list it in
  `management_ui.trusted_proxies`. A directory that can't be reached is no
  longer counted as a wrong password, on either site.
- `oidc.required_acr` can require the provider's second factor. Single sign-on
  doesn't link to someone who owns a domain or holds a delegation until a root
  owner allows it (**Allow for an hour** on their page, or
  `grant credentials allow-oidc-link`); **Withdraw** takes that back. Every new
  link emails the person, and **Unlink** on their page removes one.
- People's email addresses and Linux account details show only to those who
  manage people and to the person; search finds no one by address for anyone
  else.
- A disabled or retired person's page lists what is left to close: directory
  groups and sign-in until the sync, service-account passwords they saw,
  tokens they issued and domains they owned.
- Search answers open what comes next: the request already waiting, or a new
  one filled in. Search finds actions by their buttons' words, such as "new
  user", and lists them first.
- A new service account opens on **Password & tokens**. A person's
  **Password & tokens** tab shows only to those who can act on it.
- On the page of someone who owns a domain or holds a delegation, those who
  manage people read once that only a root owner manages the account, and get
  no buttons that would be refused.
- The email table on **Activity** says in a few words why an email wasn't sent;
  the relay's answer opens under it.
- My account's overview lists all of a person's roles and groups and what
  gives each ("Through Jenkins operator, until 12 Dec 2026"). Its services can
  be searched.
- My account's header names `selfservice_ui.mail.organization` ("Example · My
  account").
- When the directory refuses a new password, the reset or welcome link still
  works, so the person can choose another. A used welcome link says so and
  offers Sign in and Forgot password.
- My account's sign-in says when the directory can't be reached, instead of
  refusing the password.
- **Send verification email** is now **Send confirmation email**, and its email
  is titled "Confirm your email address". Request emails name groups and roles
  by display name only.
- On a phone, My account's request lists and history show as stacked rows.
- Welcome emails open a welcome page (`/enroll`); someone who has chosen a
  password in Grant gets the reset page. Links already sent keep working.
- Requiring an uppercase and a lowercase letter and a number is a password rule
  of its own, like a special character; both are off on a new installation.
- `time_zone` sets the zone both sites and mail show times in, and when a last
  day is over.
- A locked username or a busy network is told when to try again, on both
  sites.
- Only root owners change the email of, or make a reset link for, someone whose
  email password reset is off. Changing someone's email tells their previous
  confirmed address.
- History keeps sign-ins for `history.sign_in_days` (90) and everything else for
  good; the database refuses to change or delete it. `grant users pseudonymise`
  replaces a retired person's names with a pseudonym.
- A delegation's role must come from its domain or below; `r_iam_user` can't
  carry one.
- New metrics: `grant_account_mail_failed_total`,
  `grant_break_glass_sign_ins_total`, `grant_ldap_sync_duration_seconds` and
  `grant_build_info`, which carries the version. The log's first line names it
  too.
- More of a person's history shows on their page: reset links sent and opened
  by email, the first visit to a set-password link, single sign-on links a
  root owner allowed, password writes that never reported back, and
  pseudonymisation.
- My account waits up to 5 seconds for the directory to check a password, as
  management does, or `ldap.operation_timeout` if that is shorter; it was 2.
- Sessions and sign-in locks are deleted a day after they end. A database
  statement from management that runs longer than 30 seconds is cancelled.
- An instance whose database another instance has upgraded pauses its
  background work, and says so in its log, until it is replaced.
- Fixed: anyone signed in to management could read the directory sync page
  (server, bases, run errors) by sending its agree or **Sync now** form; they
  get the refusal page now.
- Fixed: reminder emails offered **Ask to keep it longer** to people who may
  not ask for that group or role.
- Fixed: after the sync stopped for another directory, people's new passwords
  and the password rules still went to it. Password changes are refused there
  now, and the rules wait, until a root owner agrees. While they wait, the
  log says why once, and again when they are applied, instead of every
  10 seconds without a reason.

### Upgrade notes

- Migrations 000055 to 000070 run at the first start and can't be rolled back:
  back up the database first.
- Delete `ldap.sync.max_removals_per_run` from `grant.yaml`; Grant doesn't start
  while it is there. The sync counts its runs in the directory from this
  version on, so an older database stops it only once a run has changed
  something; to restore a backup from before, the manual's **Backups and
  restoration** says how to check first.
- Grant no longer reads `TZ`. If you set it for the times in mail, set
  `time_zone` in `grant.yaml` instead; without it, times are in UTC.
- Where people have set passwords through Grant, or a root owner changed the
  password rules, the character rules stay as they were.
- In the API, `email`, `uid_number`, `home_directory` and `login_shell` of a
  person the caller doesn't manage are `null`; they were empty and `0`, root's
  UID.
- `administrator`'s password needs 15 characters by default, and can't be one
  of the 10,000 common passwords people's are checked against. Grant won't
  start with a shorter one: change it, or set
  `management_ui.admin_password_min_length` (8 at the lowest).
- At the first start, history deletes sign-ins older than 90 days. To keep
  more, set `history.sign_in_days` before upgrading.
- If management is behind a proxy, add it to `management_ui.trusted_proxies`,
  or every visitor shares the proxy's sign-in limit.
- With single sign-on, people who own a domain or hold a delegation and haven't
  signed in through it yet need `grant credentials allow-oidc-link` first.
- Existing delegations whose role is outside their domain keep working, but
  that role can no longer be moved.

## v0.1.0

The first public release, under the Apache License 2.0: management, the REST API, My account and the sync to 389
Directory Server or OpenLDAP, as [the manual](https://kabsdk.github.io/grant/) describes them. The image,
`ghcr.io/kabsdk/grant`, is public, and carries the licences of what it contains in `/usr/share/doc/grant/`.
