---
title: Stateful MCP sessions can cross routes and overwrite the mcpGuardrails
summary: Reuse a stateful MCP session on a different route and agentgateway applies the wrong route's guardrails, so tool calls a stricter route should block can get through.
ghsa: GHSA-7hv4-jgp9-mgx2
repo: agentgateway/agentgateway
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N
score: 5.4
cwes: [CWE-693]
ecosystem: self-hosted
packages:
  - { name: Agentgateway, affected: '<v1.7.0', patched: v1.7.0 }
fixes:
  - https://github.com/agentgateway/agentgateway/pull/4057
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: stevenctl, role: remediation_developer }
  - { login: howardjohn, role: remediation_developer }
timeline:
  - { date: 2026-10-04, event: reported }
  - { date: 2026-10-19, event: patched }
  - { date: 2026-10-27, event: released, note: v1.7.0 }
  - { date: 2026-10-27, event: published }
links:
  - { label: v1.7.0 release notes, url: 'https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0' }
---

## Summary

Agentgateway v1.6.0 and older are vulnerable to an MCP session reuse attack.
Reusing a session ID on a route targeting a different backend could combine the original backend connection with the `mcpGuardrails` of the new route. Note: this is similar to https://github.com/agentgateway/agentgateway/security/advisories/GHSA-mvgg-jvj2-4frq, but impact the `mcpGuardrails`, while the previous issue impacted the authorization policies.

## Details

Given a setup like:

```yaml
routes:
- name: sensitive
  match: /sensitive
  mcpGuardrails: guardrail-sensitive
  backend: sensitive.example.com
- name: permissive
  match: /permissive
  mcpGuardrails: guardrail-permissive
  backend: permissive.example.com
```

A user could establish a session with `sensitive` on `/sensitive`, and then later send a request to `/permissive` with that same session ID.
Agentgateway would incorrectly apply `permissive`'s guardail but connect to `sensitive`.

The issue only affects stateful MCP configurations with multiple MCP backends exposed on different routes.

## Impacted versions

This issue is fixed in Agentgateway v1.6.0. All previous versions are impacted.

## Credits

Thank you to @NotAFlightRisk for identifying and responsibly disclosing this issue.
