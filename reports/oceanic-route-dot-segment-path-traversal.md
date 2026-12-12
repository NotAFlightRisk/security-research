---
title: Dot-segment route arguments bypass the path-traversal fix
summary: An id of two dots still gets past Oceanic's path-traversal fix, so a bot asked to delete a message by a user-supplied id can be made to delete the whole channel.
ghsa: GHSA-vvqh-6735-4chc
repo: OceanicJS/Oceanic
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L
score: 6.5
cwes: [CWE-23]
ecosystem: npm
packages:
  - { name: oceanic.js, affected: '<= 1.15.0', patched: 1.16.0 }
fixes:
  - https://github.com/OceanicJS/Oceanic/commit/e8381b8d7969a1e33fc70efc97dd36d30700f5b4
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: DonovanDMC, role: remediation_developer }
  - { login: DonovanDMC, role: coordinator }
timeline:
  - { date: 2026-10-27, event: reported }
  - { date: 2026-11-01, event: triaged }
  - { date: 2026-12-06, event: patched }
  - { date: 2026-12-06, event: released, note: 1.16.0 }
  - { date: 2026-12-06, event: published }
links:
  - { label: 1.16.0 release notes, url: 'https://github.com/OceanicJS/Oceanic/releases/tag/v1.16.0' }
---

## Summary

The fix for GHSA-5h5v-hw44-f6gg (patched 1.10.4) does not fully sanitise route arguments, so a caller-supplied id containing a `..` segment still redirects a REST request to a different endpoint. A value of `..` makes `deleteMessage(channelID, "..")` send `DELETE /channels/{channelID}/` - Discord's Delete/Close Channel endpoint - instead of deleting a message, so a bot that passes end-user input as a message id can be driven to delete the channel.

## Proof of concept

The 1.10.4 `encode` tagged template percent-encodes `/` but not `.`, because `encodeURIComponent(".")` returns `.`. A bare `..` argument therefore survives and combines with the template's own separators, and Node's `fetch` applies WHATWG dot-segment normalisation before the request leaves. Run against oceanic.js 1.15.0 installed from npm:

```js
import http from "node:http";
import { Client } from "oceanic.js";

const server = http.createServer((req, res) => { console.log(req.method, req.url); res.writeHead(204).end(); });
await new Promise(r => server.listen(0, "127.0.0.1", r));
const client = new Client({ auth: "Bot x", rest: { baseURL: `http://127.0.0.1:${server.address().port}/api/v10` } });
await client.rest.channels.deleteMessage("100000000000000001", "..").catch(() => {});
```

The server receives `DELETE /api/v10/channels/100000000000000001/`, not `.../messages/..`. The same mechanism retargets other methods whose trailing id is caller-influenced (for example `removeBan`, `deleteRole`), and a `?` in an argument likewise breaks out of its path segment.

## Impact

A bot that forwards unsanitised user input as a route id - the threat model GHSA-5h5v-hw44-f6gg already accepted - can be made to act on a parent resource instead of the intended child. The clearest case is channel deletion through a delete-message command, which needs only the Manage Messages / Manage Channels permission a moderation bot normally holds.
