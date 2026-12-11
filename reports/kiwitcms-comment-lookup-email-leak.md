---
title: Unauthorized email lookup via API and comments fields
summary: Any logged-in user can work out other users' email addresses one character at a time, through a comment field the API's lookup filter forgot to block.
ghsa: GHSA-g5cw-h4xv-c546
repo: kiwitcms/kiwitcms
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
score: 4.3
cwes: [CWE-200, CWE-943]
ecosystem: self-hosted
packages:
  - { name: pub.kiwitcms.eu/kiwitcms/kiwitcms, affected: '<= 17.2', patched: '17.3' }
fixes:
  - https://github.com/kiwitcms/kiwitcms/commit/9415a53d0d502327cf0e2b35b0f6ef1e342f78d1
  - https://github.com/kiwitcms/kiwitcms/commit/fd2ae4fc4f7953ec7864573f6cca2eb94a72dab0
  - https://github.com/kiwitcms/kiwitcms/commit/1ea29d4371b3e502ae4062c00a5336e93157794f
  - https://github.com/kiwitcms/kiwitcms/commit/e452decd3f04d5f8a23115af5465206775531863
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: atodorov, role: remediation_developer }
timeline:
  - { date: 2026-11-21, event: reported }
  - { date: 2026-11-22, event: triaged }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: released, note: '17.3' }
  - { date: 2026-11-24, event: published }
links:
  - { label: 17.3 release notes, url: 'https://github.com/kiwitcms/kiwitcms/releases/tag/v17.3' }
---

## Summary

The RPC `*.filter` methods pass a caller-supplied `query` dict straight into `Model.objects.filter(**query)`, and the only access-control check on it is a field-name denylist, `inspect_rpc_args` in `tcms/rpc/handlers.py`. That denylist blocks `__email__` and any key ending in `__email` (the latter gated behind `auth.view_user`), plus `password`/`token`/`secret`/`api_key`. It misses the PII fields on the stock `django_comments.Comment` model, which are spelled with a single underscore: `user_email` and `ip_address`. So any authenticated user can traverse from a user foreign key to that user's comments and read their email address and source IP, even without the `auth.view_user` permission the denylist is meant to enforce.

By default new accounts join the `Tester` group, which holds `testcases.view_testcase` and `testruns.view_testexecution` but not `auth.view_user`. Such a user calls `TestCase.filter` with a key like `author__comment_comments__user_email__startswith`: it contains no `__email__` and does not end in `__email`, so it passes `inspect_rpc_args`, and the ORM resolves it to the email of the test case's author. The match is boolean, so the value is recovered one character at a time. The same traversal works through every user FK on the filterable models (`author`/`default_tester`/`reviewer` on `TestCase`, `assignee`/`tested_by` on `TestExecution`, `manager`/`default_tester` on `TestRun`, `reporter`/`assignee` on `Bug`), and `ip_address` leaks the same way.

Kiwi TCMS points out that `ip_address` was never recorded to begin with, so in practice only the email address leaks.

## Proof of concept

Stock `kiwitcms/kiwitcms:17.2`, default config. `attacker` is an ordinary user in the default `Tester` group (has `testcases.view_testcase`, not `auth.view_user`). `victimadmin` has email `zaphod@secret.example.org`, has posted one comment, and authored one test case.

```
POST /json-rpc/  {"method":"Auth.login","params":["attacker","..."]}
-> ok, session established

# correct first character -> the test case is returned (oracle = true)
POST /json-rpc/  {"method":"TestCase.filter","params":[{
    "author__username":"victimadmin",
    "author__comment_comments__user_email__startswith":"z"}]}
-> [ { "id": 1, ... } ]

# wrong first character -> empty (oracle = false)
POST /json-rpc/  {"method":"TestCase.filter","params":[{
    "author__username":"victimadmin",
    "author__comment_comments__user_email__startswith":"q"}]}
-> []

# the denylisted field is still blocked, confirming the boundary this bypasses
POST /json-rpc/  {"method":"TestCase.filter","params":[{"author__email__startswith":"z"}]}
-> error: "Invalid request: Unsupported field"
```

Iterating over `__startswith`/`__contains` recovers the full address and IP. `ip_address` is reached with `author__comment_comments__ip_address__startswith`.

## Impact

Any authenticated user, at the lowest default privilege level, can extract the email address and source IP of any other registered user who has posted at least one comment, bypassing the `auth.view_user` boundary that gates the `User.email` path. This is the same class as the already-published lookup-injection email-disclosure advisories (GHSA-7fw6, GHSA-c2f9, GHSA-9g83); this is the sibling the `__email` denylist does not cover, because `django_comments` stores the address under the single-underscore field `user_email`.

## Patches

- Fields `user_email` and `ip_address` are now considered to be invalid API lookups
- The comment subsystem no longer records `user_email`. `ip_address` was never recorded to begin with
- A database migration was added which clears both of these fields in the database b/c they are not needed
