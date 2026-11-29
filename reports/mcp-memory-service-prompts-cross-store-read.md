---
title: Store-scoped OAuth tokens read other stores via MCP prompts
summary: A token scoped to one memory store can read memories in every other store through MCP prompts, which skip the scope check that tools and resources make.
ghsa: GHSA-wpp8-2qcw-x4pc
repo: doobidoo/mcp-memory-service
severity: medium
cwes: [CWE-862]
ecosystem: pypi
packages:
  - { name: mcp-memory-service, affected: '>= 12.4.0, <= 12.8.0', patched: 12.9.0 }
fixes:
  - https://github.com/doobidoo/mcp-memory-service/pull/1980
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: doobidoo, role: remediation_developer }
timeline:
  - { date: 2026-11-12, event: reported }
  - { date: 2026-11-13, event: patched }
  - { date: 2026-11-13, event: released, note: 12.9.0 }
  - { date: 2026-11-13, event: published }
links:
  - { label: 12.9.0 release notes, url: 'https://github.com/doobidoo/mcp-memory-service/releases/tag/v12.9.0' }
---

## Summary

On a deployment with OAuth per-store scopes, the MCP `prompts/get` handler applies no scope check, so a token holding only a per-store grant such as `read:projectB` reads memories it was never granted. `handle_get_prompt` (`src/mcp_memory_service/server_impl.py`) dispatches straight to the prompt helpers without consulting the caller's scope, while the resource and tool paths both confine a store-scoped caller. The `memory_analysis` and `knowledge_export` prompts call `storage.search_by_tag(...)`, which has no store filter and returns matching memories from every store; the other prompts read the `default` store. Either way a token scoped to one partition reads another's data.

## Details

Each transport records the caller's OAuth scope on the request as `request.scope["mcp_auth_scope"]`, and each handler is meant to authorize against it. Two paths do. `handle_read_resource` refuses a store-restricted token outright (`if _scope is not None and "read" not in _scope.split()`), with a comment that resources span every store so a `read:<store>` token without global `read` is refused. The `tools/call` dispatch computes `store_grant_target(name, arguments)` and requires `_scope_grants(scope_str, operation, target)`, so a `read:projectB` token reaches only the store-confined read tools, only for `projectB`.

`handle_get_prompt` consults neither `_caller_scope_str()` nor `_scope_grants`; it dispatches to the helper for the requested prompt and returns the result. On the default sqlite-vec backend those helpers read through methods that are not store-scoped: `_prompt_memory_analysis` and `_prompt_knowledge_export` call `storage.search_by_tag(...)`, whose SQL filters on tags, `deleted_at` and the embedding flag only, with no `store` predicate, so it returns memories from every store. `_prompt_memory_review`, the no-filter analysis and export branches, and `_prompt_memory_cleanup` read the `default` store. The only prompt-level check added so far is the `write` gate on `learning_session`; none check the store.

## Proof of concept

On a server with OAuth enabled and more than one store in use, hold a token whose scope is `read:projectB` (a per-store grant issued through the documented authorization-code or key-gated client_credentials flow). Over Streamable HTTP or SSE:

- `prompts/get name=knowledge_export arguments={"filter":"notes,secrets"}` returns the content and metadata of every memory tagged `notes` or `secrets` across all stores, including stores the token was never granted.
- `prompts/get name=knowledge_export arguments={}` returns the 100 most recent memories of the `default` store, which the same token cannot read through `memory_list` or the `recent` resource.

Both `resources/read` and `tools/call` refuse that token for any store other than `projectB`.

## Impact

Cross-store disclosure of memory content and metadata on deployments that use per-store OAuth scopes to separate agents or tenants, which is the documented multi-store setup. A token confined to one partition reads another's memories: every store on the tag-filtered prompts, the `default` store on the rest. Read-only, and it needs a valid per-store token with OAuth enabled.
