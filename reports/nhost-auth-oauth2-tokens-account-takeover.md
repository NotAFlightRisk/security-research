---
title: Tokens issued to OAuth2 apps give full access to the user's account
summary: Tokens that Auth's OAuth2 provider gives third-party apps also work as the user's own session, so any app the user signs in to can take over their account.
ghsa: GHSA-gg22-rq78-2wph
repo: nhost/nhost
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N
score: 7.3
cwes: [CWE-287, CWE-863]
ecosystem: self-hosted
packages:
  - { name: auth, affected: '>= 0.46.0, < 0.54.0', patched: 0.54.0 }
fixes:
  - https://github.com/nhost/nhost/pull/5114
  - https://github.com/nhost/nhost/pull/5240
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: skoveit, role: remediation_developer }
  - { login: dbarrosop, role: remediation_reviewer }
  - { login: NotAFlightRisk, role: remediation_reviewer }
  - { login: skoveit, role: coordinator }
timeline:
  - { date: 2026-09-30, event: reported }
  - { date: 2026-10-01, event: triaged }
  - { date: 2026-11-27, event: patched }
  - { date: 2026-11-27, event: released, note: 0.54.0 }
  - { date: 2026-12-10, event: published }
links:
  - { label: Auth 0.54.0 release notes, url: 'https://github.com/nhost/nhost/releases/tag/auth%400.54.0' }
---

## Summary

When the Auth service runs as an OAuth2/OIDC identity provider, the tokens it issues to a third-party relying party are also accepted as first-party session tokens by its own account API. Both are signed with one key, and the bearer middleware checks only the signature, issuer and expiry, never the audience or token type. So a relying party granted nothing but `openid` can act as the signed-in user: read and change the account, mint a long-lived Personal Access Token, and read the user's stored upstream Google/GitHub tokens. The OIDC ID token works the same way, which is worse: ID tokens are made to be shared and logged, not used as credentials.

## Proof of concept

Reproduced against the published `nhost/auth:0.52.0` image with the OAuth2 provider enabled and every other setting default (`AUTH_REQUIRE_ELEVATED_CLAIM` at its default of `disabled`), against a registered client whose only scope is `openid`.

```
# 1. Relying party completes a normal authorization-code + PKCE flow and gets its tokens.
POST /oauth2/token  grant_type=authorization_code&code=...&code_verifier=...&client_id=poc-rp-client
  -> { "access_token": <A>, "id_token": <I>, ... }     # both carry aud=poc-rp-client, no Hasura claims

# 2. The relying party sends that access token to the account API.
GET  /user       Authorization: Bearer <A>   -> 200, the user's profile
POST /pat        Authorization: Bearer <A>   -> 200, { "personalAccessToken": <PAT> }

# 3. The stolen PAT is a durable credential.
POST /signin/pat   { "personalAccessToken": <PAT> }   -> 200, a full first-party session

# The ID token <I> is accepted at /user and /pat identically. A random bearer returns 401.
```

`Validate` (controller/jwt.go) passes `WithIssuer`, `WithIssuedAt` and `WithExpirationRequired` but no audience or token-purpose check; `createAccessToken`/`createIDToken` (oauth2/token.go) sign with the same `jwtGetter` as login sessions; `GetUserID` then trusts `sub`.

## Impact

Any deployment of Auth 0.46.0 up to, but not including, 0.54.0 that enables the OAuth2/OIDC provider (`AUTH_OAUTH2_PROVIDER_ENABLED=true`, off by default) is affected. The relying party should only get an identity assertion, but it (or anyone who obtains an issued token) takes the account over completely. The PAT outlives the original token, so the access is durable, and the stolen provider tokens spread the compromise to the linked Google/GitHub accounts. With the `graphql` scope the access token is also a full Hasura JWT.

## Fix

Fixed in Auth 0.54.0 by two pull requests:

- [#5114](https://github.com/nhost/nhost/pull/5114) labels every token Auth signs with what it is for, in the JWT `typ` header: `nhost-session+jwt` for sessions, `at+jwt` for OAuth2 access tokens, `JWT` for OIDC ID tokens, and `nhost-provider-state+jwt` for social sign-in state. Each endpoint now accepts only the kind meant for it. The account API, `/token/verify` and account linking accept only session tokens, and `/oauth2/userinfo` accepts only OAuth2 access tokens. Tokens signed before the upgrade keep working until they expire, but only for what they were issued for, so the account API still rejects an old OAuth2 access token or ID token.
- [#5240](https://github.com/nhost/nhost/pull/5240) builds on the same labels. It adds an optional project audience, `AUTH_JWT_AUDIENCE`, that Auth sets and checks on session and OAuth2 access tokens, and `sid` and `jti` claims that tie each token to the session it came from. These help services that verify Auth's tokens and make tokens traceable in logs. The `typ` check from #5114 is what closes this issue.

Upgrade to Auth 0.54.0 or later.
