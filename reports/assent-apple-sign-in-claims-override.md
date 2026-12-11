---
title: Unverified Sign in with Apple callback parameter can override verified ID token claims
summary: Anyone who signs in with their own Apple account can rewrite the email and user ID that Assent hands back, so apps that match accounts by email log them in as someone else.
ghsa: GHSA-9fr5-g44g-9526
cve: CVE-2026-117656
repo: pow-auth/assent
severity: critical
cvss: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
score: 9.3
cwes: [CWE-290, CWE-349]
ecosystem: hex
packages:
  - { name: assent, affected: '>= 0.1.25, < 0.3.2', patched: 0.3.2 }
fixes:
  - https://github.com/pow-auth/assent/commit/18898bde0296152165ae470078490e5798329b1b
  - https://github.com/pow-auth/assent/pull/207
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: richard-ash, role: remediation_verifier }
  - { login: danschultzer, role: remediation_developer }
  - { login: maennchen, role: coordinator }
timeline:
  - { date: 2026-10-27, event: reported }
  - { date: 2026-10-27, event: triaged }
  - { date: 2026-10-28, event: patched }
  - { date: 2026-10-28, event: released, note: 0.3.2 }
  - { date: 2026-10-30, event: published }
  - { date: 2026-10-30, event: cve }
links:
  - { label: 0.3.2 release notes, url: 'https://github.com/pow-auth/assent/releases/tag/v0.3.2' }
---

## Summary

Assent versions 0.1.25 through 0.3.1 permit the unverified `user` parameter from a Sign in with Apple callback to override identity claims from the verified ID token.

`Assent.Strategy.Apple.callback/2` merges the callback's `user` parameter over the verified ID token claims. This allows an attacker to override identity fields such as `sub` and `email`.

## Impact

Applications that use the returned Apple subject or email for account lookup, linking, verification, or access control may authenticate an attacker as another user. An attacker can exploit this by completing a valid Apple login and modifying the callback's `user` parameter.

## Patches

Version 0.3.2 ignores the callback's `user` parameter by default. When explicitly enabled, only the unverified name fields are included, and they cannot override verified identity claims.

## Workarounds

Remove the `user` parameter before calling the strategy:

```elixir
params
|> Map.delete("user")
|> Assent.Strategy.Apple.callback(config)
```
