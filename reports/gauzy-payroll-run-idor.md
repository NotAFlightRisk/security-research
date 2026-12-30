---
title: Cross-organization IDOR in payroll run endpoints
summary: Someone who runs payroll for one organisation in Ever Gauzy can read, approve, pay or cancel the payroll of any other in the same tenant, just by sending its id.
ghsa: GHSA-h9m5-9rm7-7h93
repo: ever-co/gauzy
severity: medium
cwes: [CWE-639, CWE-863]
ecosystem: self-hosted
packages:
  - { name: ever-gauzy, affected: '< 111.348.2', patched: 111.348.2 }
fixes:
  - https://github.com/ever-co/gauzy/pull/12429
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: evereq, role: remediation_developer }
  - { login: evereq, role: coordinator }
timeline:
  - { date: 2026-12-06, event: reported }
  - { date: 2026-12-13, event: triaged }
  - { date: 2026-12-13, event: patched }
  - { date: 2026-12-21, event: released, note: 111.348.2 }
  - { date: 2026-12-29, event: published }
links:
  - { label: 111.348.2 release notes, url: 'https://github.com/ever-co/gauzy/releases/tag/v111.348.2' }
---

## Summary

The payroll-run endpoints (`PayrollRunController`, `packages/core/src/lib/payroll-run/`) take `organizationId` as a bare `@Query` parameter and act on whatever organization it names, with no check that the caller belongs to it. Any authenticated user who holds a payroll permission but is not a tenant admin (so is meant to be confined to the one organization of their token) can read, edit, approve, pay, cancel and delete the payroll runs of any other organization in the same tenant, just by passing its id.

## Details

Gauzy confines a non-admin caller to a single organization in two ways: the CRUD base applies `currentOrganizationBoundary()` (`core/crud/organization-boundary.ts`), and a request-named organization id is checked by the `@IsOrganizationBelongsToUser()` class-validator on a DTO. The single-id payroll routes use neither. `getStatistics`, `findById`, `getSummary`, `update`, `submit`, `approve`, `process`, `cancel` and `removeItem` declare `@Query('organizationId', UUIDValidationPipe) organizationId: ID`, so the value is a plain string the DTO validator never sees, and every `PayrollRunService` method queries `this.typeOrmRepository` directly with `where: { id, tenantId, organizationId }` (tenantId from `RequestContext`, organizationId from the client), so the base organization boundary never runs either. The sibling routes that take a validated DTO, `findAll` (`PayrollRunQueryDTO`), `findItems` and `create`, carry `@IsOrganizationBelongsToUser()` and are fine. `tenantId` is always pinned from the request, so this is cross-organization within one tenant, not cross-tenant.

## Proof of concept

An authenticated user of organization A in tenant T, holding `ORG_PAYROLL_VIEW` and scoped by their token to organization A, finds another organization's id B (organization ids travel in employee, team and project listings), and calls:

`GET /api/payroll-run/statistics?organizationId=<B>`

`getStatistics` returns organization B's total gross pay, deductions, net pay and headcount per currency across its paid runs. With a run id (also returned to any member), `GET /api/payroll-run/:id?organizationId=<B>` and `/:id/summary` return the run and its per-employee gross/deduction/net. With `ORG_PAYROLL_EDIT` or `ORG_PAYROLL_APPROVE`, the same organizationId on the `PUT /:id`, `/:id/submit`, `/:id/approve`, `/:id/process` and `/:id/cancel` routes lets the caller edit, submit, approve, mark paid and cancel organization B's runs, and `DELETE /:id/items/:itemId` removes its line items.

## Impact

Any tenant that runs more than one organization and grants a payroll role to a non-admin is exposed. That person is meant to see only their own organization, the boundary exists to keep them there, but these routes let them read every other organization's salary figures and approve, pay or cancel their payroll runs. Tenant admins are unaffected, they reach every organization by design.

## Patches

Fixed in 111.348.2 (`f69cc1a6ab`): the routes of a single payroll run and the statistics check that the caller belongs to the organization they name.
