---
title: Pre-2FA login token accepted as a full authentication token
summary: Someone who knows your password can skip two-factor by using the token Cleanuparr hands out before the code step, and grab your permanent API key with it.
ghsa: GHSA-3fm3-83p4-jg22
repo: Cleanuparr/Cleanuparr
severity: medium
cwes: [CWE-287]
ecosystem: self-hosted
packages:
  - { name: Cleanuparr, affected: '<= 2.11.0', patched: 2.11.1 }
fixes:
  - https://github.com/Cleanuparr/Cleanuparr/pull/896
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Flaminel, role: remediation_developer }
timeline:
  - { date: 2026-11-14, event: reported }
  - { date: 2026-11-14, event: patched }
  - { date: 2026-11-15, event: released, note: 2.11.1 }
  - { date: 2026-11-15, event: published }
links:
  - { label: 2.11.1 release notes, url: 'https://github.com/Cleanuparr/Cleanuparr/releases/tag/v2.11.1' }
---

## Summary

The short-lived "login token" that Cleanuparr issues after a correct password, but before the two-factor code, is accepted as a full authentication token on the API. `POST /api/auth/login` returns this token with `requiresTwoFactor: true` when TOTP is enabled, and the TOTP code is only meant to be checked afterwards at `/api/auth/login/2fa`. But the JWT bearer pipeline never checks the token's type, so sending the login token as `Authorization: Bearer <token>` authenticates to every `[Authorize]` endpoint without the second factor. Anyone who knows the password - the exact case two-factor exists to cover - reaches the whole admin API, including the permanent API key.

## Proof of concept

On a fresh Cleanuparr 2.11.0 (Docker) with an account created and TOTP enabled through the setup wizard:

```sh
# password only, no TOTP code
curl -sX POST http://host:11011/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<password>"}'
# -> {"requiresTwoFactor":true,"loginToken":"eyJ...","tokens":null}

# use that loginToken as a bearer token, still no TOTP
curl -s http://host:11011/api/account/api-key -H "Authorization: Bearer eyJ..."
# -> {"apiKey":"5b66...2514"}   (HTTP 200)
```

The same token reads `GET /api/configuration/sonarr` and the rest of the admin surface. A request with no token, or a malformed token, returns 401, so it is the signed login token that is being accepted, not an open endpoint.

## Details

`GenerateLoginToken` and `GenerateAccessToken` (`Cleanuparr.Infrastructure/Features/Auth/JwtService.cs`) both call the same `GenerateToken`, signing with the same key and the same issuer and audience (`Cleanuparr`); they differ only in a `token_type` claim (`login` vs `access`) and lifetime. The JWT bearer options (`Cleanuparr.Api/DependencyInjection/AuthDI.cs`) validate issuer, audience, lifetime and signature only; the single `JwtBearerEvents` handler is `OnMessageReceived` for the SignalR query token, there is no `OnTokenValidated`, and the fallback policy is just `RequireAuthenticatedUser`. `JwtService.ValidateAccessToken`, which would reject a non-`access` type, is never called anywhere in the pipeline. So a `login` token satisfies `[Authorize]` the same as an `access` token.

## Impact

Two-factor authentication is bypassed for any account that has it enabled: a password alone gives full admin access for the login token's five-minute window. Within that window `GET /api/account/api-key` returns the account's API key, a permanent credential that survives a password change, so access persists indefinitely. From there every stored download-client and *arr credential is reachable, and the connection-test endpoint can be pointed at an attacker host to send a saved *arr API key to it.
