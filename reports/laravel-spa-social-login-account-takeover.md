---
title: 'Social sign-in trusts the provider email, enabling account takeover'
summary: Sign in through a social provider that reports someone else's email, and laravel-spa logs you into their account with an API token, no password needed.
ghsa: GHSA-xjwp-5m2p-g5vc
repo: jeremykenedy/laravel-spa
severity: medium
cwes: [CWE-290, CWE-352]
ecosystem: self-hosted
packages:
  - { name: jeremykenedy/laravel-spa, affected: '< 8.0.1', patched: 8.0.1 }
fixes:
  - https://github.com/jeremykenedy/laravel-spa/pull/600
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: ucsurf, role: reporter }
  - { login: jeremykenedy, role: remediation_developer }
timeline:
  - { date: 2026-10-30, event: patched }
  - { date: 2026-10-30, event: released, note: 8.0.1 }
  - { date: 2026-10-30, event: published }
links:
  - { label: 8.0.1 release notes, url: 'https://github.com/jeremykenedy/laravel-spa/releases/tag/v8.0.1' }
---

## Summary

When social sign-in is enabled, the OAuth callback `GET /api/oauth/{driver}/callback` signed the user into any local account that shared the provider-returned email whenever no `(provider, provider_user_id)` link existed yet. It did not check that the provider had verified that email, and it linked the provider to the account and issued a Sanctum API token for it. Separately, the OAuth `state` for signed-out sign-ins was the same value on every request and the callback accepted it, or no state at all, so it gave no login CSRF protection.

## Impact

Takeover of any local account whose email an attacker can present through a configured provider: the attacker is signed in as the victim and receives an API token, with no password and no victim interaction. Social sign-in is an advertised feature of the project, so this is reachable in normal use rather than a misconfiguration, and the ceiling is full account takeover.

## Caveat

It depends on a configured provider returning an email the attacker controls or that the provider does not verify; providers that only ever return verified emails are not a vector for the account matching issue.

## Fix

Fixed in 8.0.1. The callback signs into an existing local account only through the stored `(provider, provider_user_id)` link, or when the provider explicitly reports the email as verified and the local account has verified it too. A missing or blank email never matches a local account. The OAuth state is now a random, single use value stored server side for ten minutes and tied to the provider, and the callback rejects a missing or unknown state. Upgrade to 8.0.1.

## References

- Same issue in Laravel Auth: GHSA-jx8j-cr99-5r2h
- Fix: https://github.com/jeremykenedy/laravel-spa/pull/600
