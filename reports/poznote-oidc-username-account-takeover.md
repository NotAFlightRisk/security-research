---
title: OIDC login can take over an existing local account
summary: Anyone who can pick their own username at Poznote's SSO provider can log in as the local account with that name, the default admin included.
ghsa: GHSA-83x4-696r-pg99
repo: timothepoznanski/Poznote
severity: medium
cwes: [CWE-287, CWE-290]
ecosystem: self-hosted
packages:
  - { name: timothepoznanski/poznote, affected: '<= 6.124.0', patched: '<= 6.126.0-beta' }
fixes:
  - https://github.com/timothepoznanski/Poznote/commit/82e9df7de97a5149b1b017f4ca4d42e386c1bf55
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: timothepoznanski, role: coordinator }
  - { login: timothepoznanski, role: remediation_developer }
timeline:
  - { date: 2026-10-21, event: reported }
  - { date: 2026-10-21, event: patched }
  - { date: 2026-10-21, event: released, note: 6.126.0-beta }
  - { date: 2026-10-21, event: published }
links:
  - { label: 6.126.0-beta release notes, url: 'https://github.com/timothepoznanski/Poznote/releases/tag/6.126.0-beta' }
---

## Summary

When OIDC is enabled, poznote links an incoming SSO identity to a pre-existing local account by the `preferred_username` claim alone, with no check that the claim is trustworthy. An attacker whose IdP token carries `preferred_username` set to a victim's local username (the default `admin` account is the obvious target) is logged in as that account, because the account has no OIDC subject yet and nothing else blocks the match.

## Proof of concept

1. At the configured IdP, get a token whose `preferred_username` is the target's local username. The default `admin` is the obvious one to aim at; any logged-in user can also list every username via `GET /api/v1/users/profiles` unless `TENANT_ISOLATION` is set. Realistic where the IdP allows self-chosen usernames or self-registration.
2. Complete the SSO login. In `oidc_find_or_provision_user` (src/public/oidc.php) the `sub` lookup misses for the new identity, then the username branch matches the victim via `getUserProfileByUsername($preferredUsername)` (oidc.php:922). `oidcRejectForeignLink` only rejects a candidate that already has a different, non-empty `oidc_subject` (oidc.php:915), so a never-linked account passes, the attacker's `sub` is bound to it (oidc.php:1016), and the session starts as the victim. The same mapping also runs on the bearer-token API path (auth.php:1876), so the capture can happen on a first API call.

The email branch just below uses `getUserProfileByVerifiedEmail`, commented that a self-set email "must not capture someone's first SSO login" (oidc.php:926). The username branch has no equivalent check, so an unverified, self-asserted username does exactly what the code elsewhere takes care to forbid.

## Impact

Any existing local account can be taken over, the admin included, which is full control of the instance: every user's notes and attachments, user management and instance settings. The `OIDC_AUTO_CREATE_USERS` check runs only after the username match (oidc.php:933), so disabling auto-create does not stop takeover of an account whose username is known.
