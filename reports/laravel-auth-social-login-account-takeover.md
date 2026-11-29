---
title: 'Social sign-in trusts the provider email, enabling account takeover'
summary: Sign in through a social provider that reports someone else's email, and Laravel Auth logs you straight into their account, no password needed.
ghsa: GHSA-jx8j-cr99-5r2h
repo: jeremykenedy/laravel-auth
severity: medium
cwes: [CWE-290]
ecosystem: self-hosted
packages:
  - { name: jeremykenedy/laravel-auth, affected: '<= 13.0.0', patched: 13.0.1 }
fixes:
  - https://github.com/jeremykenedy/laravel-auth/pull/687
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: jeremykenedy, role: remediation_developer }
timeline:
  - { date: 2026-10-30, event: reported }
  - { date: 2026-10-30, event: patched }
  - { date: 2026-10-30, event: released, note: 13.0.1 }
  - { date: 2026-10-30, event: published }
links:
  - { label: 13.0.1 release notes, url: 'https://github.com/jeremykenedy/laravel-auth/releases/tag/v13.0.1' }
---

## Summary

When social sign-in is enabled, the callback logs the user into any local account that shares the provider-returned email, with no check that the provider verified that email and no link between the social account and the local account. Someone who controls a social account carrying a victim's email at a configured provider can log in as the victim.

## Proof of concept

`getSocialHandle` looks the account up by email alone, `User::where('email', '=', $socialUserObject->email)->first()`, and on a hit calls `auth()->login($existingUser, true)` (app/Http/Controllers/Auth/SocialController.php:58-63). The callback route `GET /social/handle/{provider}` is public (routes/web.php:39).

No `email_verified` (or equivalent) claim is checked, and the stored `(provider, social_id)` link (`resolveSocialUser`, :91-102) is consulted only on the new-user branch, never for an existing local account. So a normal password-registered account is matched and logged in purely on the email string the provider returns.

Attack: against a provider the deployer has configured that returns an unverified or user-settable email, point a social account at the victim's email, start `/social/redirect/{provider}` and complete the callback. The victim's account is logged in (with remember), no password and no victim interaction.

## Impact

Takeover of any local account whose email an attacker can present through a configured provider. Social sign-in is the project's advertised feature, so this is reachable in normal use rather than a misconfiguration, and the ceiling is full account takeover.

## Caveat

It depends on a configured provider returning an email the attacker controls or that the provider does not verify; providers that only ever return verified emails are not a vector. Checking a verified-email signal, and matching on the stored `(provider, social_id)` link instead of the email, closes it.
