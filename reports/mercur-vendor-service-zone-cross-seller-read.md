---
title: Vendor service-zone GET route missing seller ownership check
summary: Any seller on a Mercur marketplace can read another seller's service zones, shipping setup and all, just by asking for the zone's id under one of their own fulfillment sets.
ghsa: GHSA-r7gm-rgf8-5q8m
repo: mercurjs/mercur
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: npm
packages:
  - { name: '@mercurjs/core', affected: '>= 2.1.0, <= 2.4.0', patched: 2.4.1 }
fixes:
  - https://github.com/mercurjs/mercur/pull/1739
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: vholik, role: remediation_developer }
timeline:
  - { date: 2026-10-23, event: reported }
  - { date: 2026-11-04, event: patched }
  - { date: 2026-11-04, event: released, note: 2.4.1 }
  - { date: 2026-11-04, event: published }
links:
  - { label: 2.4.1 release notes, url: 'https://github.com/mercurjs/mercur/releases/tag/v2.4.1' }
---

## Summary

The vendor API route `GET /vendor/fulfillment-sets/{id}/service-zones/{zone_id}` confirms that the caller's seller owns the fulfillment set `id`, but then loads the service zone by `zone_id` alone with no check that the zone belongs to that set. Any authenticated seller who owns one fulfillment set can therefore read any service zone in the store by its id, including zones that belong to other sellers. The response returns the zone's name and its full geo/shipping configuration, a cross-tenant information disclosure in a marketplace whose whole purpose is to keep sellers isolated.

## Proof of concept

The GET handler (`packages/core/src/api/vendor/fulfillment-sets/[id]/service-zones/[zone_id]/route.ts`) gates only on `validateSellerFulfillmentSet(scope, sellerId, id)`, which resolves `id` to its stock location and checks that location is linked to the caller's seller. It never binds `zone_id`:

```
await validateSellerFulfillmentSet(req.scope, sellerId, id)
const { data: [service_zone] } = await query.graph({
  entity: "service_zone",
  filters: { id: zone_id },        // zone_id is never tied back to `id`
  fields: req.queryConfig.fields,
})
res.json({ service_zone })
```

As seller A (who owns fulfillment set `A_set`), with a valid vendor session and `A_set` owned by A, request a service zone `B_zone` that belongs to seller B:

```
GET /vendor/fulfillment-sets/{A_set}/service-zones/{B_zone}
```

The ownership check passes (A owns `A_set`), the zone lookup matches on id alone, and B's service zone is returned.

The sibling POST and DELETE handlers in the same file do bind the id: both call `retrieveFulfillmentSet(id, { relations: ["service_zones"] })` and `throw NOT_FOUND` when `fulfillmentSet.service_zones.find(s => s.id === zone_id)` is empty. Only GET omits that step.

## Impact

A seller reads the name and geo/shipping configuration of any other seller's service zones, a per-seller isolation break of the same class as the already-fixed vendor media route, GHSA-qc6m-3g2c-xv4v.

## Fix

Fixed in `@mercurjs/core` **2.4.1** by mercurjs/mercur#1739: `GET /vendor/fulfillment-sets/:id/service-zones/:zone_id` now binds the zone to the fulfillment set in the path. Versions 2.1.0 through 2.4.0 are affected.
