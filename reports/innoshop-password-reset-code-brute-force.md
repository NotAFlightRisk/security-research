---
title: Account takeover via brute-forceable password-reset code
summary: Knowing someone's email is enough to take over their InnoShop account, since the six-digit reset code can be guessed over and over with nothing to stop you.
ghsa: GHSA-2g8r-hg58-xp6c
repo: innocommerce/innoshop
severity: medium
cwes: [CWE-307, CWE-640]
ecosystem: packagist
packages:
  - { name: innocommerce/innoshop, affected: '<= 0.9.2', patched: 1.0.1 }
fixes:
  - https://github.com/innocommerce/innoshop/commit/92ef50c9ce24a985420284cdb5714674e4293835
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: yushine, role: remediation_developer }
timeline:
  - { date: 2026-10-28, event: reported }
  - { date: 2026-11-18, event: patched }
  - { date: 2026-11-18, event: released, note: 1.0.1 }
  - { date: 2026-11-18, event: published }
links:
  - { label: 1.0.1 release notes, url: 'https://github.com/innocommerce/innoshop/releases/tag/v1.0.1' }
---

## Summary

The password reset flow stores a single 6-digit code for the account and verifies it with no brute-force protection: the front-end route group has no rate limiting, a wrong guess neither deletes the code nor counts against a limit (the code is removed only on success or after 10 minutes), and the code is generated with `mt_rand`, which is not a secure generator. So an attacker who knows a victim's email can guess the code and take over the account.

## Proof of concept

`AccountService::sendVerifyCode` sets `$code = mt_rand(100000, 999999)` and stores one `reset` code per email for 10 minutes. `verifyUpdatePassword` looks up `{account, code, type: reset}`; a wrong code throws but never deletes the row or records the attempt, and the `front` middleware group (bootstrap/app.php) has no `ThrottleRequests`.

```
POST /forgotten/verify_code   { email }                 # one code emailed to the victim
# then, unthrottled, until it matches (request a fresh code to roll the 10-minute window):
POST /forgotten/password      { email, code, password } # 000000..999999
# the matching guess sets the victim's password.
```

The reset pages are CSRF-protected, but the token is a per-session value the attacker fetches once and reuses, so it doesn't limit automation. Exhausting the whole space in a single window needs a high sustained request rate; in practice an attacker spreads guesses across several windows.

## Impact

Any account is takeable given only its email address. The `mt_rand` code weakens it further, since the values are more predictable than a secure random source.
