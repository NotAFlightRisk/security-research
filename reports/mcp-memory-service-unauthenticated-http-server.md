---
title: mcp-memory-server HTTP transport starts without authentication
summary: Bind mcp-memory-server to a network address and anyone who can reach it can read, plant and delete your memories, as it never checks for an API key or OAuth.
ghsa: GHSA-26rx-6fvr-qjqg
repo: doobidoo/mcp-memory-service
severity: high
cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H
score: 8.1
cwes: [CWE-306]
ecosystem: pypi
packages:
  - { name: mcp-memory-service, affected: '< 11.15.0', patched: 11.15.0 }
fixes:
  - https://github.com/doobidoo/mcp-memory-service/pull/1443
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: doobidoo, role: coordinator }
  - { login: doobidoo, role: remediation_developer }
timeline:
  - { date: 2026-10-03, event: reported }
  - { date: 2026-10-03, event: patched }
  - { date: 2026-10-03, event: released, note: 11.15.0 }
  - { date: 2026-10-03, event: published }
links:
  - { label: 11.15.0 release notes, url: 'https://github.com/doobidoo/mcp-memory-service/releases/tag/v11.15.0' }
---

## Summary

The `mcp-memory-server` entry point serves the full MCP tool surface (store, retrieve, delete, list memories) over Streamable HTTP with no authentication and no bind check. Its sibling transports call `_assert_bind_is_authenticated()` and refuse to start on a non-loopback address when no API key or OAuth is configured; this entry point skips that guard, so an operator who binds it to a reachable interface for the "remote MCP clients" use it documents gets an unauthenticated server that any network caller can read, write, and delete memories through. This is the same missing-authentication weakness as GHSA-2hh8-qjxc-43x3 on a transport that fix did not cover.

## Proof of concept

Against `mcp-memory-service==11.14.0` from PyPI (default `sqlite_vec` backend):

```
MCP_SSE_HOST=0.0.0.0 memory server --streamable-http

MCP_HTTP_HOST=0.0.0.0 mcp-memory-server
```

A client with no `Authorization` and no `X-API-Key` header then drives the tools:

```python
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async with streamablehttp_client("http://TARGET:8000/mcp") as (r, w, _):
    async with ClientSession(r, w) as s:
        await s.initialize()
        await s.call_tool("store_memory", {"content": "planted", "tags": ["x"]})
        print(await s.call_tool("retrieve_memory", {"query": "planted", "n_results": 3}))
```

`tools/list` returns 8 tools including `store_memory`/`retrieve_memory`/`delete_memory`/`list_memories`; `store_memory` and `retrieve_memory` both succeed and the planted record is read back.

## Impact

An unauthenticated network attacker can read every stored memory, plant or overwrite memories, and delete them. `mcp_server.py` builds `FastMCP(...)` with no `auth`/`token_verifier` and `main()` calls `mcp.run("streamable-http")` with no credential or bind check of any kind. The entry point's own docstring says it is "intended for remote/HTTP-based MCP clients only," and the project docs set `MCP_HTTP_HOST=0.0.0.0` for network use, so the reachable deployment is the documented one.

## Caveat

Reaching it from the network needs the server bound to a non-loopback address (`MCP_HTTP_HOST=0.0.0.0` or a routable host); on the default `127.0.0.1` bind only local callers are affected. Setting an API key or OAuth does not help, because this entry point never consults either.
