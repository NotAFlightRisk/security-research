---
title: Blind SQL injection in task-list sort parameter
summary: Anyone who can open a Worklenz project can inject SQL through the task list's sort field and read the whole database, a bit at a time.
ghsa: GHSA-j433-jjgf-4237
repo: Worklenz/worklenz
severity: high
cwes: [CWE-89]
ecosystem: self-hosted
packages:
  - { name: Worklenz, affected: '< 3.4.3', patched: 3.4.3 }
fixes:
  - https://github.com/Worklenz/worklenz/commit/85a90ef29965ec46f05cc603f344650f52bfe90b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: chamikaJ, role: remediation_developer }
  - { login: chamikaJ, role: coordinator }
timeline:
  - { date: 2026-10-16, event: reported }
  - { date: 2026-11-23, event: patched }
  - { date: 2026-11-23, event: released, note: 3.4.3 }
  - { date: 2026-12-07, event: published }
links:
  - { label: 3.4.3 release notes, url: 'https://github.com/Worklenz/worklenz/releases/tag/v3.4.3' }
---

## Summary

The task-list endpoint `GET /api/v1/tasks/list/v3/:id` builds its `ORDER BY` clause by string-interpolating the `field` query parameter, so any authenticated user who can open a project can inject SQL and read the whole database. `field` is checked against an allow-list of known sort columns, but when it doesn't match, the raw value is kept and dropped straight into the query. It's the same `ORDER BY` injection as GHSA-f2f8-2ppj-85pf - that fix moved the other list endpoints onto a `SqlHelper` allow-list, but this sink in `TasksControllerV2.getQuery` still falls through to the raw value.

## Proof of concept

Stood up from the project's own docker-compose (self-hosted v3.2.0 images), signed up a normal account, and queried a project it owns:

```
GET /api/v1/tasks/list/v3/<PROJECT_ID>?group=status&order=asc&field=<PAYLOAD>
```

With Postgres statement logging on, `field=INJECT_MARKER` ran verbatim as `ORDER BY INJECT_MARKER ASC`. A time-based payload then reads across tables:

```
field=(CASE WHEN (SELECT count(*)>0 FROM users WHERE email LIKE 'a%') THEN (SELECT 1 FROM pg_sleep(3)) ELSE 1 END)
```

The response took 3.10s when the condition held and 0.06s when it didn't, so an attacker reads any table (credentials, tokens) a bit at a time. The endpoint still returns 200, so it's a blind channel.

## Impact

Anyone who can reach the project in `:id` can do this - a team member, or a guest with list-view access (`verifyProjectAccess`/`verifyGuestViewAccess`). The other inputs to the query are parameterised, so stacked statements aren't available, but boolean and time-based extraction of the whole database is.
