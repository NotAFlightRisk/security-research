---
title: OAuth state check in 0.5.30 passes a callback that carries no state (bypass of GHSA-xc49-mgwh-9pjv)
summary: A sign-in callback that leaves out the state parameter passes nuxt-auth-utils' state check, so one link can log you into the attacker's account or link theirs to yours.
ghsa: GHSA-889p-xjqp-6559
repo: atinux/nuxt-auth-utils
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
score: 5.4
cwes: [CWE-352]
ecosystem: npm
packages:
  - { name: nuxt-auth-utils, affected: '>= 0.5.30, <= 0.5.31', patched: 0.5.32 }
fixes:
  - https://github.com/atinux/nuxt-auth-utils/commit/37c453b6581791aa0bd6a8f3df839b6026b7dfdb
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: nnx0r, role: reporter }
  - { login: darrinmn9, role: reporter }
  - { login: bestkolobok, role: reporter }
  - { login: atinux, role: coordinator }
  - { login: atinux, role: remediation_developer }
timeline:
  - { date: 2026-10-03, event: reported }
  - { date: 2026-10-16, event: patched }
  - { date: 2026-10-16, event: released, note: 0.5.32 }
  - { date: 2026-10-16, event: published }
links:
  - { label: 0.5.32 release notes, url: 'https://github.com/atinux/nuxt-auth-utils/releases/tag/v0.5.32' }
  - { label: 'The earlier state check advisory (GHSA-xc49-mgwh-9pjv)', url: 'https://github.com/atinux/nuxt-auth-utils/security/advisories/GHSA-xc49-mgwh-9pjv' }
---

## Summary

nuxt-auth-utils guards its OAuth callbacks against login CSRF by comparing the callback's `state` against a value held in the `nuxt-auth-state` cookie, with `query.state !== state`. On a callback `handleState()` reads that cookie, and `getCookie` returns `undefined` when it's absent, which it is unless the user is mid-login. A callback carrying a `code` but no `state` parameter then compares `undefined !== undefined`, which is false, so the check passes and the login completes for a `code` the server never issued a state for. GHSA-xc49-mgwh-9pjv added this comparison to fix providers that had no state check; the comparison itself is bypassable when state is absent on both sides.

## Proof of concept

Verified against nuxt-auth-utils 0.5.30 from npm, driving the package's own compiled GitHub handler with the provider's token and user endpoints stubbed.

One request, sent as a victim who isn't mid-login so holds no `nuxt-auth-state` cookie:

`GET /auth/github?code=<code bound to the attacker>`

The handler reaches `onSuccess` and establishes the session. The same request with a wrong, non-empty `state` is rejected with a 500 state mismatch, so the gap is the absent-state case, not the comparison in general.

## Impact

An attacker starts a login, keeps the `code` the provider issues to this app, and sends the victim to the callback above. The session is established for the attacker's identity (login CSRF); where an app links the callback identity to the signed-in user, the attacker's identity is linked to the victim's account.

This affects providers that authenticate by comparing `state` to the stored value, the non-PKCE ones, GitHub included. PKCE providers aren't affected: a forged callback lacks the `nuxt-auth-pkce` cookie, so the token exchange fails. 0.5.32 fixes it.
