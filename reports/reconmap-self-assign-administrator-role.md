---
title: Any user can self-assign the administrator role
summary: Any logged-in account, even a client, can make itself an administrator with one request to its own profile, and then read every project, finding and report.
ghsa: GHSA-c3fq-8h7m-r632
repo: reconmap/reconmap
severity: high
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: reconmap/reconmap, affected: '>= 3.3.0' }
fixes:
  - https://github.com/reconmap/reconmap/commit/56a9c964ccd27158e40e2ef7e89570ce20b14f3b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: santiagolizardo, role: remediation_developer }
timeline:
  - { date: 2026-11-01, event: reported }
  - { date: 2026-11-14, event: patched }
  - { date: 2026-11-14, event: published }
---

## Summary

The self-service profile update `PATCH /api/users/{id}` accepts a `role` field from any authenticated user editing their own account, with no check that the caller is an administrator. A `user`- or `client`-role account can PATCH its own record to `administrator` and gain full control of the instance. The role the authorisation layer trusts is read back from the database on every request, so the escalation takes effect on the attacker's next call.

## Proof of concept

As an ordinary `user`-role account (id 42 is the attacker's own id), send one request:

```http
PATCH /api/users/42
Authorization: Bearer <attacker's own token>
Content-Type: application/json

{"role": "administrator"}
```

OPA authorises it: the policy allows any request where `resource_type` is `users` and the target is the caller's own id, and the policy input never includes the request body. The update handler then parses `role`, and because the one field-level guard (`locale`/`timezone`/`preferences`) only applies to non-owners, it sets the account's role to administrator in the database and updates the matching Keycloak group. On the next request the user is reloaded from the database, OPA sees role `administrator`, and the unconditional administrator rule grants everything.

## Impact

Vertical privilege escalation from the lowest authenticated role to full administrator: managing all users and their roles, and reading every project, client organisation, finding and report. The only precondition is any authenticated account on the instance.
