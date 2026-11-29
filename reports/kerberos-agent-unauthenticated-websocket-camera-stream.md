---
title: Unauthenticated WebSocket exposes live camera stream
summary: Anyone who can reach the agent, or any website its operator visits, can open the WebSocket without logging in and watch the live camera feed.
ghsa: GHSA-q87w-x826-g4jr
repo: kerberos-io/agent
severity: high
cwes: [CWE-306]
ecosystem: go
packages:
  - { name: github.com/kerberos-io/agent/machinery, affected: '<= 3.14.3', patched: 3.14.4 }
fixes:
  - https://github.com/kerberos-io/agent/pull/361
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: cedricve, role: remediation_developer }
timeline:
  - { date: 2026-11-03, event: reported }
  - { date: 2026-11-21, event: patched }
  - { date: 2026-11-21, event: released, note: 3.14.4 }
  - { date: 2026-11-21, event: published }
links:
  - { label: 3.14.4 release notes, url: 'https://github.com/kerberos-io/agent/releases/tag/v3.14.4' }
---

## Summary

The `/ws` WebSocket endpoint is registered without the JWT middleware that guards every other data route, so an unauthenticated client can open it and ask for the live camera stream. A `stream-sd` message makes the agent forward decoded camera key-frames back over the socket, which hands anyone who can reach the HTTP port the live video feed. The upgrader also accepts any Origin, so a page in a browser the operator visits can open the socket cross-origin and read the same feed.

## Proof of concept

1. Open `ws://<agent-host>:<port>/ws` with no Authorization header and no token.
2. Send `{"client_id":"x","message_type":"stream-sd"}`.
3. The server streams back `{"message_type":"image", ...}` messages whose body carries base64 JPEG key-frames of the live feed.

`machinery/src/routers/http/routes.go:21` registers `/ws` with no `authMiddleware.MiddlewareFunc()`, unlike `/config` (:27, :33) and the whole `/api` group (:44). `WebsocketHandler` (`machinery/src/routers/websocket/main.go`) performs no token check, and its upgrader's `CheckOrigin` always returns true. The `stream-sd` branch calls `ForwardSDStream`, which reads packets from the RTSP capture queue, decodes key-frames, resizes them, and base64-encodes them into `image` messages.

## Impact

Any network-reachable client, and any website the operator visits (cross-origin, since `CheckOrigin` returns true), can watch the live camera feed with no credentials. The agent binds its HTTP server to all interfaces by default (`r.Run(":" + port)`). The JWT middleware already supports a `query: token` lookup, so the same stream can serve the authenticated dashboard without being left open.
