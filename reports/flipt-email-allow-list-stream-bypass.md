---
title: OIDC email_matches bypassed on evaluation snapshot streams
summary: Flipt doesn't check its email allow-list on streams, so anyone with an account at your login provider can read all your feature flags, even if their email isn't on the list.
ghsa: GHSA-3qj9-74m9-cmmj
repo: flipt-io/flipt
severity: medium
cwes: [CWE-306, CWE-863]
kind: access-control
ecosystem: go
packages:
  - { name: go.flipt.io/flipt, affected: '>= 2.0.0, <= 2.14.2', patched: 2.14.3 }
fixes:
  - https://github.com/flipt-io/flipt/commit/28c138fc5e1b01a2de54a055534421753c355c2b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: markphelps, role: remediation_developer }
  - { login: markphelps, role: coordinator }
timeline:
  - { date: 2026-11-19, event: reported }
  - { date: 2026-12-14, event: triaged }
  - { date: 2026-12-14, event: patched }
  - { date: 2026-12-14, event: released, note: 2.14.3 }
  - { date: 2026-12-15, event: published }
links:
  - { label: 2.14.3 release notes, url: 'https://github.com/flipt-io/flipt/releases/tag/v2.14.3' }
---

## Summary

The OIDC `email_matches` allow-list, which the docs present as the way to lock down who can reach the Flipt API, is only enforced on unary gRPC calls. It is never applied to the streaming RPCs. So a user who signs in through the configured provider with an email that fails the allow-list still gets a valid client token and can stream full flag snapshots for any environment and namespace.

## Details

In `internal/cmd/authn.go`, when `authentication.required` is set and OIDC `email_matches` is configured, `EmailMatchingUnaryInterceptor` is appended to `unaryInterceptors` only. There is no matching stream interceptor, so the stream chain is JWT, client token and `AuthenticationRequired` with no email check. The OIDC callback (`internal/server/authn/method/oidc/server.go`) mints the client token via `CreateAuthentication` from the id-token claims without looking at the email, so the allow-list is a request-time filter, not a login gate. A non-matching user therefore holds a usable token; it is just supposed to be rejected on every request.

The streaming evaluation RPC `EvaluationSnapshotNamespaceStream` (`internal/server/evaluation/client/server.go`) is served on gRPC and over HTTP at `GET /client/v2/environments/{env}/namespaces/{ns}/stream`. It carries no extra gate, and `authorization.exclude.evaluation` defaults to `true` (`internal/config/authorization.go`), so authorization never covers it either. With authentication the only gate and the email filter absent on streams, the token reaches it. The unary snapshot RPC and every other unary call are rejected for the same token, which is the asymmetry.

## Proof of concept

1. Configure OIDC with an `email_matches` pattern (for example `^.*@corp\.com$`) and `authentication.required: true`, as documented for locking the API down. Leave `authorization` and the evaluation excludes at their defaults.
2. Sign in through the provider with an account whose email does not match (with Google, any Google account). The callback sets the session and mints a client token; copy it.
3. Send it as a bearer token to `GET /client/v2/environments/default/namespaces/default/stream` with a JSON `Accept` header. The response is the full namespace snapshot: flags, variants, rules and segments.
4. The same token on the unary `.../snapshot` endpoint is refused with an email-match error.

## Impact

Anyone with an account at the configured identity provider, email allow-list notwithstanding, can read the complete flag configuration of every environment and namespace. For a Google or other large provider that is effectively anyone. They need no Flipt role, since evaluation is excluded from authorization by default. They do have to name the environment and namespace, and `default/default` is the usual pair.

## Patches

Fixed in 2.14.3. An email that isn't on the list is now turned away at sign-in, before it gets a token, and streams check the list as well, which covers tokens issued before the update. With `email_matches` set, an email that the provider says is unverified is refused too.
