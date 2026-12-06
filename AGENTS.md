# Repository instructions

## Real email must be sent by the user

The user requires any action that sends actual email to be performed by them.
Never cause mail to a real mailbox: don't create people with
`send_password_link`, press **Reset password** or **Send confirmation email**,
use My account's email flows on real accounts, or send through a real SMTP relay
or email provider in any other way.

Deploying or restarting a Grant that has real mail settings is allowed. Grant
emails when a person asks, when a request needs or gets a decision, and before
access ends. A start does deliver mail that is already waiting, though, so check
first:

```sql
SELECT state, purpose, count(*) FROM account_mail_outbox
WHERE state IN ('queued', 'retrying', 'leased') GROUP BY 1, 2;
```

If anything is waiting, tell the user what it is and let them decide.

Prepare the exact steps and identify their recipients and expected messages,
then ask the user to perform the sending action and report the result. Permission
to continue a phase does not override this requirement. This applies to tests,
private pilots, invitations, recovery, delivery rehearsals and production rollout.

Automated checks may use disposable local SMTP capture fixtures with synthetic
recipients after verifying that the fixture stores messages locally and cannot
forward them. Existing account mail/image tests use this approach. Continue
implementation and fixture-only testing while real delivery evidence is pending;
record that evidence as pending rather than claiming it passed.
