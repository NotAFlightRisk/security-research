---
title: OAuth tag grants did not restrict backend access on Streamable HTTP and SSE
summary: A client with a token for just one tag can still list and call the tools of every backend the 1MCP agent fronts, over Streamable HTTP and SSE.
ghsa: GHSA-qpm5-84hx-fcr6
repo: 1mcp-app/agent
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N
score: 8.1
cwes: [CWE-863]
ecosystem: npm
packages:
  - { name: '@1mcp/agent', affected: '<= 0.40.1', patched: 0.40.2 }
fixes:
  - https://github.com/1mcp-app/agent/pull/773
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: amanverma-wsu, role: reporter }
  - { login: basavesh, role: reporter }
  - { login: swarnpriya, role: reporter }
  - { login: gaopeng32, role: reporter }
  - { login: xizhibei, role: remediation_developer }
timeline:
  - { date: 2026-11-19, event: reported }
  - { date: 2026-11-23, event: patched }
  - { date: 2026-11-23, event: released, note: 0.40.2 }
  - { date: 2026-11-25, event: triaged }
  - { date: 2026-11-25, event: published }
links:
  - { label: 0.40.2 release notes, url: 'https://github.com/1mcp-app/agent/releases/tag/v0.40.2' }
---

## Summary

On the HTTP MCP transports (`/mcp`, the streamable route and `/sse`), an OAuth token that was granted only a subset of server tags is not confined to those tags when the request carries no tag filter. The token's grant is checked but never applied as a ceiling on which backends the request can reach, so a client approved for `tag:A` can list and call the tools of every connected backend, read their resources and fetch their prompts. The REST tool-invocation API enforces the grant correctly; the MCP transports do not.

## Details

`scopeAuthMiddleware` derives `grantedTags` from the token scopes and, when the request asked for no tags, sets `res.locals.validatedTags = grantedTags` but leaves `res.locals.tagFilterMode` at `none` (sdk/legacy/transport/http/middlewares/scopeAuthMiddleware.ts, the no-requested-tags branch). The three MCP config builders carry that pair through unchanged (`buildConfig` in transport/http/routes/modernHttpRoutes.ts, `buildConfigFromRequest` in transport/http/routes/streamableHttpRoutes.ts, and the inline config in sdk/legacy/transport/http/routes/sseRoutes.ts). `FilteringService.getFilteredConnections` then lets the mode decide whether the tags matter: with `tagFilterMode === 'none'` it returns every connected backend and never looks at `tags` (core/filtering/filteringService.ts). Both tool listing and tool invocation resolve their server set through this same path (`resolveCapabilityVisibility` in core/protocol/requestHandlerUtils.ts), so the grant restricts neither.

The REST path repairs exactly this state: `buildFilterConfig` converts a `none` mode with non-empty granted tags into a `simple-or` filter over those tags, with a comment that scoped tokens must not enumerate out-of-scope servers (transport/http/routes/inspectHelpers.ts), and `backendPreparationAdmission` independently re-checks the target backend against `grantedTags` (application/backendPreparationAdmission.ts). Neither step exists on the MCP transports. The same gap means an explicit negated or advanced filter (for example `tag-filter=not A`) is not intersected with the grant either, since `FilteringService` applies the request's filter without a granted-tag ceiling.

## Proof of concept

1. Run with authentication enabled (what any non-loopback deployment needs) and two backend servers on different tags, say `fs` (filesystem) and `secrets`.
2. Obtain a token for a client approved for only `tag:fs` - either the client requests that scope, or the operator unticks the other group on the consent screen.
3. Connect to `/mcp` (or `/sse`) with that token and send `tools/list` with no `tags`, `tag-filter` or `preset` query parameter. The response includes the tools of the `secrets` server.
4. Send `tools/call` for a `secrets` tool. It executes. The same request against the REST tool-invocation API is refused.

## Impact

A client the operator deliberately restricted to one tag reaches every backend the aggregator fronts, so the scope boundary that tags exist to enforce is lost. Where the out-of-scope backends hold credentials, filesystem access or write-capable tools, that is the whole access-control model gone. The attacker is any holder of a tag-scoped token; a full-scope token (what a client that requests no scope is granted) is unaffected.

## Remediation

Upgrade `@1mcp/agent` to **0.40.2 or later**. Version 0.40.2 enforces the token's tag grant during backend selection. If you cannot upgrade immediately, isolate mutually untrusted clients and their permitted backends on separate runtimes.
