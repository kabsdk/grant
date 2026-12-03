# Security policy

## Reporting a problem

Please report a security problem privately, never in a public issue: use **Report a vulnerability** on the
repository's Security tab, [github.com/kabsdk/grant/security/advisories/new](https://github.com/kabsdk/grant/security/advisories/new).
Say which version you run, what an attacker could do, and how to reproduce it. Do not include real passwords or
personal data.

The fix is released as a new version, and the advisory is published with it, crediting you if you want.

## Supported versions

Only the latest release is supported; upgrade to it first ([Upgrades](https://kabsdk.github.io/grant/#upgrades)).

## What counts

Anything that breaks the security model in the documentation ([Security model](https://kabsdk.github.io/grant/#security)),
for example:

- something a [rule that always holds](https://kabsdk.github.io/grant/#always) forbids, done through management, the
  API, My account or the command line;
- a way into management, the API or My account without a valid sign-in or token;
- a password, session, token or email link where the manual says Grant doesn't keep or show it;
- Grant writing outside its own subtrees of the directory;
- a change that leaves no record in the history.

The [known limits](https://kabsdk.github.io/grant/#known-limits) are not vulnerabilities.
