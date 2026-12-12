---
title: Cross-tenant access to project links via unguarded endpoints
summary: Any Worklenz account can read, add, change and delete the links on another team's projects, because the project-links endpoints never checked who was asking.
ghsa: GHSA-pfmm-pxhf-m923
repo: Worklenz/worklenz
severity: medium
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: Worklenz, affected: '< 3.4.3', patched: 3.4.3 }
fixes:
  - https://github.com/Worklenz/worklenz/commit/8d23a08d138262f6e794e33963c38e52696cb533
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: chamikaJ, role: remediation_developer }
  - { login: chamikaJ, role: coordinator }
timeline:
  - { date: 2026-11-16, event: reported }
  - { date: 2026-11-23, event: patched }
  - { date: 2026-11-23, event: released, note: 3.4.3 }
  - { date: 2026-12-07, event: published }
links:
  - { label: 3.4.3 release notes, url: 'https://github.com/Worklenz/worklenz/releases/tag/v3.4.3' }
---

## Summary

The project-links endpoints under `/api/v1/projects/:projectId/links` have no authorization middleware, so any authenticated user can read, add, edit and delete the links of a project belonging to another team. The handlers filter only on the `projectId` from the URL, never on the caller's team or project membership.

## Details

`project-links-api-router.ts` wires all four routes straight to the controller with no guard:

```ts
projectLinksApiRouter.get("/", safeControllerFunction(ProjectLinksController.list));
projectLinksApiRouter.post("/", safeControllerFunction(ProjectLinksController.create));
projectLinksApiRouter.put("/:linkId", safeControllerFunction(ProjectLinksController.update));
projectLinksApiRouter.delete("/:linkId", safeControllerFunction(ProjectLinksController.remove));
```

It is mounted at `projects-api-router.ts` (`projectsApiRouter.use("/:projectId/links", projectLinksApiRouter)`), and `/api/v1` is behind `isLoggedIn` only (`app.ts`), so the only requirement is any valid session. The controller queries (`project-links-controller.ts`) scope on the client-supplied project id alone: `list` is `WHERE pl.project_id = $1`, `update` is `WHERE id = $4 AND project_id = $5`, `remove` is `WHERE id = $1 AND project_id = $2`, and `create` inserts a row with `project_id` from the URL (stamped with the attacker's own team id). None of them check that the project belongs to the caller's team.

The sibling sub-routers mounted under the same `/:projectId` prefix all guard themselves: `project-files-api-router.ts` and `project-saved-views-api-router.ts` apply `verifyProjectAccess("params", "projectId")` to every route, and that middleware denies when the project's team is not the caller's team. The links router is the only one of the group with no such check.

## Proof of concept

The attacker is any registered user; they need the target project's id (a UUID, which Worklenz exposes in project URLs and shares across collaborators).

1. Read another team's links: `GET /api/v1/projects/<victim_project_id>/links` returns the link titles, URLs, descriptions and the names of who added them.
2. Inject a link into the victim's project: `POST /api/v1/projects/<victim_project_id>/links` with `{"title":"...","url":"https://attacker.example"}`. The row then shows in the victim project's link list.
3. Delete a victim link: `DELETE /api/v1/projects/<victim_project_id>/links/<link_id>`.

## Impact

Cross-tenant read, write and delete of another team's project links. An attacker who knows a project id can enumerate its links, plant links (title, description and an http/https URL of their choosing) into a project they have no access to, and remove existing ones. This is the missing-authorization pattern that `verifyProjectAccess` exists to prevent, left off one sub-router.

## Remediation

This vulnerability has been resolved in Worklenz version `3.4.3`.
- **Relevant Commits:** 8d23a08d1
- **Verified Release:** [v3.4.3](https://github.com/Worklenz/worklenz/releases/tag/v3.4.3)
- **PR References:** [PR #1004](https://github.com/Worklenz/worklenz/pull/1004), [PR #1018](https://github.com/Worklenz/worklenz/pull/1018)
