---
title: 'Uncontrolled resource consumption from JSON Schema $ref expansion'
summary: A chat request with a JSON schema under 2 KB expands exponentially in the gateway's shared processor, hanging it or running it out of memory for every tenant behind it.
ghsa: GHSA-x8g6-w83h-p745
repo: theagentrouter/agent-router
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H
score: 6.5
cwes: [CWE-400]
ecosystem: go
packages:
  - { name: github.com/envoyproxy/ai-gateway, affected: '<= 1.1.0', patched: 1.2.0 }
fixes:
  - https://github.com/theagentrouter/agent-router/pull/2774
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: nacx, role: remediation_developer }
  - { login: mathetake, role: remediation_reviewer }
timeline:
  - { date: 2026-10-01, event: reported }
  - { date: 2026-10-02, event: triaged }
  - { date: 2026-10-02, event: patched }
  - { date: 2026-10-07, event: released, note: 1.2.0 }
  - { date: 2026-10-07, event: published }
links:
  - { label: 1.2.0 release notes, url: 'https://github.com/theagentrouter/agent-router/releases/tag/v1.2.0' }
---

## Summary

A small crafted JSON Schema in a chat request makes Envoy AI Gateway expand it into an exponentially larger structure, exhausting CPU and memory in the external processor that handles every request through the gateway. A body under 2 KB is enough to hang or OOM it.

## Proof of concept

When a request is translated for a Vertex AI (Gemini) backend, `jsonSchemaDereference` (`internal/translator/jsonschema_helper.go`) resolves `$ref`s while tracking only the ones live on the current path, so two sibling `$ref`s to the same definition each re-expand it in full. A per-path depth cap bounds recursion but nothing caps the total node count, so a chain of definitions that each reference the one below it twice expands to about 2^N nodes. It is reached under default config for any Gemini model whose name does not contain 2.5 or 3.

On v1.1.0, a 15-level chain of this shape (a 1458-byte body) does not finish in 20 seconds, while an equal-size linear schema returns in about 4 ms, and each added level roughly quadruples the time.

## Impact

Any client that can send a chat request to a Vertex-backed route can hang or OOM the shared external processor with a few kilobytes, denying service to every tenant behind it. The schema is expanded before any upstream call, so the cost is paid regardless of backend or credentials. Present in 1.1.0 and on main.
