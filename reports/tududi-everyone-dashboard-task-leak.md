---
title: Cross-user task disclosure via the Everyone dashboard
summary: A member who shares just one thing with you, or is in a group with you, can read your private tasks and their notes off tududi's Everyone dashboard.
ghsa: GHSA-f4p3-5486-mh7g
repo: chrisvel/tududi
severity: medium
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: chrisvel/tududi, affected: '<= 1.9.3', patched: 1.9.4 }
fixes:
  - https://github.com/chrisvel/tududi/pull/1926
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: a25370, role: reporter }
  - { login: chrisvel, role: coordinator }
  - { login: chrisvel, role: remediation_developer }
timeline:
  - { date: 2026-10-16, event: reported }
  - { date: 2026-10-18, event: patched }
  - { date: 2026-10-18, event: released, note: 1.9.4 }
  - { date: 2026-10-18, event: published }
links:
  - { label: 1.9.4 release notes, url: 'https://github.com/chrisvel/tududi/releases/tag/v1.9.4' }
---

## Summary

`GET /api/everyone` returns every task assigned to one of your workspace collaborators without checking whether you're allowed to read it. So an ordinary member who shares a single resource with another member (or is in a group with them, or was created by the same admin) can read that member's private, never-shared tasks through this endpoint.

## Proof of concept

On a stock instance (`chrisvel/tududi:latest`, v1.9.3), with two ordinary non-admin members, B and C:

1. B makes a private project and a task in it assigned to themselves, with a note.
2. B shares one unrelated note with C; C accepts. B and C are now workspace collaborators.
3. C has no access to B's project: `GET /api/project/<uid>` and `GET /api/task/<uid>` both return 403.
4. C calls `GET /api/everyone`. The response contains B's private task, with its name, note body, project id and assignee.

`getEveryoneDashboard` (`backend/modules/everyone/service.js`) builds `assigned_to IN [collaborators' self-person uids]` as one branch of an `Op.or` and runs it with no task-readability check. The sibling `getGroupBoard` runs the same assigned-to query but also ANDs in `ownershipOrPermissionWhere('task', viewerId)`, so it only ever returns tasks the viewer can read. The Everyone board is missing that one clause.

## Impact

A member reads the title and note body of another member's tasks that were never shared with them, as long as the victim assigned the task to themselves, which is what the board is built to show. The only precondition is a workspace link: one accepted share in either direction, a shared group, or the admin-created-member relationship, which needs no sharing at all. Read-only, no write or delete.

The fix is one line: add `ownershipOrPermissionWhere('task', userId)` to `getEveryoneDashboard`, the clause `getGroupBoard` already uses.
