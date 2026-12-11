---
title: Cross-tenant IDOR in the task-dependencies module
summary: Any signed-up user can read, add, change and delete the task dependencies of every organisation on the server, along with each creator's email address.
ghsa: GHSA-cvrp-pq4j-hhwg
repo: Taskosaur/Taskosaur
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: taskosaur, affected: '<= 0.1.2', patched: 0.1.3 }
fixes:
  - https://github.com/Taskosaur/Taskosaur/commit/ffa97bca677d2c4726bd7490c50f12952e172fd2
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: devadattas, role: remediation_developer }
timeline:
  - { date: 2026-10-19, event: reported }
  - { date: 2026-11-15, event: patched }
  - { date: 2026-12-01, event: released, note: 0.1.3 }
  - { date: 2026-12-01, event: published }
links:
  - { label: 0.1.3 release notes, url: 'https://github.com/Taskosaur/Taskosaur/releases/tag/v0.1.3' }
---

## Summary

Every endpoint under `/task-dependencies` sits behind the global authentication guard but has no object-level authorization, so any authenticated user can read, create, modify and delete the task dependencies of any organization on the instance. The controller never passes the caller's identity to the service, and the service looks up `TaskDependency` rows by id alone, with no check that the caller belongs to the related task's organization. It's the same cross-tenant IDOR class already published for this project's other modules (time-entries, workflows, notifications), in one those fixes didn't reach.

## Proof of concept

Stood up from the project's own `docker-compose.yml` (image `taskosaur/taskosaur:latest`), default config, registration left at its default (enabled). Two accounts, created through the public register endpoint:

1. As a victim account, create an organization, a workspace, a project, two tasks, and one dependency between them (all normal product use).
2. Register a second account (the attacker). It belongs to no organization and is not a member of the victim's organization.
3. The attacker reads every dependency on the instance, unscoped:

```
GET /api/task-dependencies        (Authorization: Bearer <attacker JWT>)
-> 200, returns the victim's row:
   { "id": "<dep uuid>",
     "dependentTask": { "title": "Victim task ONE" },
     "blockingTask":  { "title": "Victim task TWO" },
     "createdByUser": { "email": "victim@example.com", ... } }
```

4. The attacker deletes the victim's dependency by its id:

```
DELETE /api/task-dependencies/<dep uuid>   (attacker JWT)  -> 204
```

5. The victim re-reads its own task and the dependency is gone:

```
GET /api/task-dependencies/task/<victim task uuid>   (victim JWT)
-> 200, { "dependsOn": [], "blocks": [] }
```

`GET /api/task-dependencies/:id`, `PATCH /api/task-dependencies/:id`, `POST /api/task-dependencies` (which also takes an attacker-chosen `createdBy`), and the `GET /task-dependencies/task/:taskId` reads behave the same way.

## Impact

Registration is on by default, so any account can do this. The read side is a cross-tenant disclosure of every organization's task-dependency graph plus each creator's email address; the write side is cross-tenant tampering with another organization's workflow. Knowing a record id is the only barrier, and the unscoped list endpoint hands those out.
