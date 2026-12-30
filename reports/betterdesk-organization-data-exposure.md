---
title: Organization read endpoints lack authorization, exposing every org's data
summary: Any BetterDesk console login, even a read-only one, can see every organisation's settings, devices and address book. An operator can add or remove devices in any of them too.
ghsa: GHSA-jg66-x5j7-2m53
repo: UNITRONIX/BetterDesk
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: UNITRONIX/BetterDesk, affected: '<= 3.6.87', patched: 3.6.88 }
fixes:
  - https://github.com/UNITRONIX/BetterDesk/commit/f491f8c859d4b87e4ab15ca517810ff9fd78465c
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: UNITRONIX, role: remediation_developer }
  - { login: UNITRONIX, role: coordinator }
timeline:
  - { date: 2026-12-20, event: reported }
  - { date: 2026-12-21, event: patched }
  - { date: 2026-12-21, event: published }
---

## Status

The fix is in 3.6.88, but so far that's only on the project's `dev` branch. The newest release as of 30 December 2026 is 3.6.80, and its code still has the gap, so look for a release numbered 3.6.88 or later.

## Summary

BetterDesk authorizes web-console users only in its Node layer, because the Go backend treats the console's shared API key as the super-admin role and so bypasses its own per-org `requireOrgMembership` and permission checks (`betterdesk-server/api/auth_handlers.go`). In `web-nodejs/routes/organizations.routes.js` the organization *read* endpoints carry only the `requireAuth` middleware, while every write to the same resources requires `org.edit` or `org.manage_devices` and the sibling `GET /api/panel/org/:id/users` read requires `user.view` plus `org.manage_users`. So any authenticated account, down to the most restricted `viewer` role, reads every organization's data.

## Proof of concept

A `viewer` session (it holds no `org.*` permission and no `user.view`) calls:
- `GET /api/panel/org` - lists every organization; `handleListOrgs` returns all orgs for the admin-keyed call.
- `GET /api/panel/org/<id>/settings`, `/devices`, `/address-book`, `/device-groups`, `/peer-credentials` - returns that org's settings, device roster, shared address book (peer IDs, aliases, tags), device groups and per-peer credential-present flags, for any `<id>`.

Each handler proxies to the Go backend with the console's admin API key (`web-nodejs/services/betterdeskApi.js`), so `requireOrgMembership` is bypassed and the org id is never checked against the caller. An `operator` additionally holds `org.manage_devices` globally, so `POST` and `DELETE /api/panel/org/<id>/devices` assign or remove devices in any organization.

## Impact

Any authenticated console user reads the configuration, device inventory and address book of every organization, and an operator tampers with any organization's device roster. The `GET .../users` read and every write are correctly gated, which marks the missing check on the other reads as an oversight, not a design choice. The stored credential secrets and address-book passwords aren't exposed, only their presence flags.

## Patches

Fixed in 3.6.88. Reading an organisation needs `user.view` now, and the console tells the Go backend who's really asking instead of using its shared admin key for everyone. That means the backend's own role and membership checks run again, so an operator can only touch the organisations they belong to.
