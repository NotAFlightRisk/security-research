---
title: Cross-organization IDOR in equipment-sharing organization endpoint
summary: Any employee in Ever Gauzy can see what equipment another organisation in the same tenant has shared out, and who with, just by putting that organisation's id in the URL.
ghsa: GHSA-vmmh-jvxr-2mp5
repo: ever-co/gauzy
severity: medium
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: ever-gauzy, affected: '< 111.355.8', patched: 111.355.8 }
fixes:
  - https://github.com/ever-co/gauzy/commit/ab7178a827c6e3727f5028204fc14ad6ab06f6fd
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: evereq, role: remediation_developer }
  - { login: evereq, role: coordinator }
timeline:
  - { date: 2026-12-23, event: reported }
  - { date: 2026-12-29, event: patched }
  - { date: 2026-12-29, event: released, note: 111.355.8 }
  - { date: 2026-12-29, event: published }
links:
  - { label: 111.355.8 release notes, url: 'https://github.com/ever-co/gauzy/releases/tag/v111.355.8' }
---

## Summary

`GET /equipment-sharing/organization/:id` returns every equipment-sharing record for the organization id in the URL, filtered only by the caller's tenant and never by the organizations the caller belongs to. Any authenticated user holding `ORG_EQUIPMENT_SHARING_VIEW` - a permission the default EMPLOYEE role is seeded with - can read another organization's equipment sharings just by passing that organization's id.

## Details

The route binds the organization id as a bare primitive, `@Param('id', UUIDValidationPipe) organizationId: ID`, so the `@IsOrganizationBelongsToUser` validator, which only runs on DTO properties, never fires. `EquipmentSharingService.findEquipmentSharingsByOrganizationId` then reads the repository directly: the TypeORM path filters on `tenantId` (from `RequestContext`) and the supplied `organizationId` alone, and the MikroORM path does `findAndCount({ tenantId, organizationId })`. Neither goes through the CRUD organization boundary, so nothing confines the result to the caller's own organizations. The siblings are the tell: the `pagination` route takes a `BaseQueryDTO` whose `where` is a `TenantOrganizationBaseDTO` (its `organizationId` is validated), and the create path runs through the boundary-wrapped base CRUD, which rejects a foreign organization.

## Proof of concept

1. Authenticate as an ordinary user with the EMPLOYEE role in organization A, tenant T.
2. Take any other organization id B in the same tenant - they appear throughout API payloads and URLs.
3. Call `GET /api/equipment-sharing/organization/{B}` with the session bearer token.
4. The response lists every equipment-sharing record of organization B, with its employees, teams and equipment, though the caller belongs to no part of B.

## Impact

An authenticated member of one organization reads equipment-sharing data belonging to any other organization in the same tenant, breaking the organization isolation the product enforces for non-admins. It is cross-organization, not cross-tenant: the tenant stays pinned, so the exposure is bounded to organizations within the attacker's own tenant. It is the same class of missing organization scoping as the payroll-run endpoints, in a separate module.

## Patches

Fixed in 111.355.8 (`ab7178a827`): the list by organization answers only for an organization the caller belongs to. Tenant admins keep every organization of their tenant.
