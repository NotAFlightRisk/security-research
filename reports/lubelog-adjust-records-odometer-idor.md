---
title: IDOR in AdjustRecordsOdometer allows cross-user record tampering
summary: Any signed-in LubeLogger user can rewrite the mileage on everyone else's service, repair, fuel and odometer records, just by sending their record ids.
ghsa: GHSA-54wf-mg6h-56xh
repo: hargata/lubelog
severity: medium
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: hargata/lubelog, affected: '<= 1.7.4', patched: '>= 1.7.5' }
fixes:
  - https://github.com/hargata/lubelog/commit/767638d3862f81cfe6113ae509dacca84d53641f
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: hargata, role: remediation_developer }
timeline:
  - { date: 2026-11-17, event: reported }
  - { date: 2026-11-19, event: patched }
  - { date: 2026-11-19, event: released, note: 1.7.5 }
  - { date: 2026-11-19, event: published }
links:
  - { label: 1.7.5 release notes, url: 'https://github.com/hargata/lubelog/releases/tag/v1.7.5' }
---

## Summary

`AdjustRecordsOdometer` in `Controllers/VehicleController.cs` bulk-adjusts the mileage on the records named by the client's `recordIds`, but never checks that those records belong to a vehicle the caller may edit. Any authenticated user can overwrite the mileage on any other user's service, repair, upgrade, fuel and odometer records.

## Proof of concept

1. Sign in as an ordinary user and pick one of your own vehicles; note its `vehicleId`.
2. Set that vehicle's `OdometerDifference` and `OdometerMultiplier` (e.g. multiplier `0` to zero records out, or a big difference to inflate them).
3. Record ids are sequential LiteDB integers shared across every vehicle, so a victim's ids are just 1, 2, 3, and so on.
4. `POST /Vehicle/AdjustRecordsOdometer` with `vehicleId` set to your own vehicle, `importMode` = `ServiceRecord`, and `recordIds` set to the victim's ids.
5. The victim's records now hold the mileage computed from your vehicle's settings.

## Details

The action's only guard is `[TypeFilter(typeof(CollaboratorFilter), ...)]`, and `CollaboratorFilter` (Filter/CollaboratorFilter.cs) checks the `vehicleId` argument alone, so your own vehicle passes it. The body then loads each record with the unscoped `GetServiceRecordById(recordId)`, changes `Mileage`, and saves it with a LiteDB `Upsert` by the record's own id, so the write lands on the victim's row.

Every sibling bulk action (`DuplicateRecords`, `MoveRecords`, `DeleteRecords`, `EditMultipleRecords`, `BulkCreateOdometerRecords`) calls `_userLogic.UserCanEditVehicle(GetUserID(), existingRecord.VehicleId, ...)` on each loaded record first; this one doesn't.

## Impact

Any authenticated user can corrupt every other user's records by enumerating ids, which matches your SECURITY.md line "Records data being accessed and modified by unauthorized users."
