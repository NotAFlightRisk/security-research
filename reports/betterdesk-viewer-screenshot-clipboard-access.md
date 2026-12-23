---
title: Read-only viewers can capture any device's screen and clipboard
summary: A BetterDesk account that's only meant to see the list of devices can take a screenshot of any of them and read its clipboard, copied passwords and all.
ghsa: GHSA-452p-g8mh-rmvm
repo: UNITRONIX/BetterDesk
severity: medium
cwes: [CWE-200, CWE-863]
kind: access-control
ecosystem: self-hosted
packages:
  - { name: UNITRONIX/BetterDesk, affected: '<= 3.6.55', patched: 3.6.56 }
fixes:
  - https://github.com/UNITRONIX/BetterDesk/commit/b51368b92467df75fc979ea99bc43c0475702ace
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: UNITRONIX, role: remediation_developer }
  - { login: UNITRONIX, role: coordinator }
timeline:
  - { date: 2026-11-20, event: reported }
  - { date: 2026-12-13, event: triaged }
  - { date: 2026-12-13, event: patched }
  - { date: 2026-12-13, event: released, note: 3.6.56 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 3.6.56 release notes, url: 'https://github.com/UNITRONIX/BetterDesk/releases/tag/v3.6.56' }
---

## Summary

The console's device screenshot and clipboard-read endpoints require only the `device.view` permission, which the built-in read-only `viewer` role holds, while every comparable capability (the live screen viewer, keyboard/mouse/terminal input, file reads, clipboard writes) requires `device.connect` or `device.edit`. A `viewer` can therefore capture a live JPEG of any device's screen and read its clipboard through two documented endpoints, exposing on-screen content and copied secrets of devices they were only meant to list. Device scope defaults to open, so every enrolled device is reachable.

## Details

`POST /api/devices/:id/screenshot` and `GET /api/devices/:id/clipboard` are gated by `requirePermission('device.view')` (web-nodejs/routes/devices.routes.js:1742 and :1718). The built-in `viewer` role is granted `device.view` but not `device.connect` or `device.edit` (web-nodejs/middleware/auth.js). The siblings that act on the same devices are stricter: the live screen viewer websocket requires `device.connect` (web-nodejs/services/remoteRelay.js, `authorizeViewerDevice`), mouse/key/text input, terminal execute and file read all require `device.edit` (devices.routes.js:1753, :1774, :1785, :1797, :1641), and clipboard write requires `device.edit` (:1726). A one-shot screenshot shows the same thing as the `device.connect` live viewer, and a single file read needs `device.edit`, yet a full-screen capture needs only `device.view`. Both under-gated handlers reach the agent through `proxyAgentRequest` (:1539), which applies only the device-scope filter (open by default) and returns the agent's reply (the JPEG, or the clipboard text) straight to the caller.

## Proof of concept

As any account holding the built-in `viewer` role (the read-only observer or auditor role an admin creates), with a valid session and the CSRF token the console issues on its pages:

```
POST /api/devices/<device-id>/screenshot
Cookie: <viewer session>
X-CSRF-Token: <token>
Content-Type: application/json

{}
```

The response is `{ "success": true, "data": <base64 JPEG of the device's current screen> }` when the device's agent is online. `GET /api/devices/<device-id>/clipboard` returns that device's clipboard text the same way. A correctly gated endpoint returns 403 for a viewer; these return the data (or 503 when the agent happens to be offline), which is the authorization gap. The CSRF token is the viewer's own; this is the viewer using their own credentials, not a cross-site attack.

## Impact

A read-only `viewer` can read the live screen contents (open documents, messages, on-screen credentials) and clipboard (often copied passwords) of any enrolled device, a capability the console otherwise reserves for `device.connect` and `device.edit`. Cross-privilege information disclosure of arbitrary devices to the lowest-privilege role.

## Patches

Fixed in 3.6.56. Taking a screenshot now needs `device.connect`, the same as the live viewer, and reading the clipboard needs `device.edit`, the same as writing to it.
