---
title: Cross-tenant disclosure via unguarded activity-log and gantt endpoints
summary: Any signed-up user can read another organisation's activity feed and any project's Gantt data, because neither endpoint checked who was asking.
ghsa: GHSA-m729-p6jc-qfx3
repo: Taskosaur/Taskosaur
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: taskosaur, affected: '<= 0.1.2', patched: 0.1.3 }
fixes:
  - https://github.com/Taskosaur/Taskosaur/commit/08e3de558c68d5e33c7b76f136f43a950c10aee9
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: devadattas, role: remediation_developer }
timeline:
  - { date: 2026-11-19, event: reported }
  - { date: 2026-11-21, event: patched }
  - { date: 2026-12-01, event: released, note: 0.1.3 }
  - { date: 2026-12-01, event: published }
links:
  - { label: 0.1.3 release notes, url: 'https://github.com/Taskosaur/Taskosaur/releases/tag/v0.1.3' }
---

## Summary

The `activity-logs` and `gantt` controllers are guarded by `JwtAuthGuard` alone, so they authenticate the caller but never check tenant membership. Every other data controller (`tasks`, `workspaces`, `organizations`, `sprints`) also adds `RolesGuard` with `@Roles`, which refuses a non-member with "Not a member of this scope"; these two skip it. So any authenticated user who supplies an organization or project id reads that tenant's data without belonging to the organization, workspace or project. It's the same cross-tenant missing-authorization class already published for this project's other modules, in a pair of read controllers the recent fixes didn't reach.

## Proof of concept

Stood up from the project's own `docker-compose.yml` (image `taskosaur/taskosaur:latest`), default config, registration left at its default (enabled). An attacker registered through the public endpoint belongs to no organization.

```
# attacker holds a valid JWT but is a member of nothing
GET /api/activity-logs/organization/<victim org id>/recent   -> 200
  the org's cross-project activity: task titles, the full task object, project/workspace/org names
GET /api/activity-logs/organization/<victim org id>/stats    -> 200
  activity counts plus each actor's display name and user id:
  { "activitiesByUser": [ { "userId": "...", "userName": "Vic Tim", "count": 4 } ] }
GET /api/gantt/project/<victim project id>                    -> 200
  the project's task titles, dates, assignee names and dependency graph
GET /api/activity-logs/task/<victim task id>/activities       -> 200
  the task's activity records, including old/new value snapshots
```

The same attacker is refused by the guarded siblings, which shows the two controllers are missing the check rather than the data being public:

```
GET /api/tasks?organizationId=<victim org id>       -> 403 "Not a member of this scope"
GET /api/workspaces?organizationId=<victim org id>  -> 403 "Not a member of this scope"
GET /api/organizations/slug/<victim org slug>       -> 403 "Not a member of this scope"
```

## Details

`APP_GUARD` installs `JwtAuthGuard` globally, and `RolesGuard` is applied per controller, enforcing a scope only when the route carries non-empty `@Roles` metadata. `activity-log.controller.ts` and `gantt.controller.ts` declare `@UseGuards(JwtAuthGuard)` with no `RolesGuard`, `@Scope` or `@Roles`, and their services query by the caller-supplied id alone (`getRecentActivityByOrganizationComprehensive`, `getOrganizationActivityStats`, `getTaskActivities`, `getProjectGanttData`) with no caller argument, so authorization for every route on both controllers stops at authentication.

## Impact

Any registered user can read another organization's activity feed and stats (task titles, full task objects, member display names and user ids) and any project's or sprint's gantt data (task titles, dates, assignees, dependencies), across tenant boundaries, as long as they hold the target organization or project id. Registration is on by default. The barrier is knowing the target id, the same barrier as this project's other published cross-tenant advisories.
