# Offline password denylist

Snapshot of the SecLists 10,000 common credentials list, under its included MIT license.
Source: https://raw.githubusercontent.com/danielmiessler/SecLists/913b327317496d062bcc7cace524aaad8a693be2/Passwords/Common-Credentials/10k-most-common.txt
SHA-256: `68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce`

Grant revision `seclists-10k-913b32731749-grant2` also rejects a small set of predictable long values and `Password1!` / `Password123!`. Matching is case insensitive on the complete submitted value. No trimming, Unicode normalization, substring exclusion or network lookup is performed. Password bytes sent to LDAP remain unchanged. This bounded common-value list is not a complete corpus of breached passwords; review and update it before each production release.
