---
title: SSRF in channel availability and stream-probe endpoints
summary: Any m3u-editor user can point a channel at an address inside the server's network and have the server check it, which tells them which hosts and ports are up.
ghsa: GHSA-6r5g-cm2r-vp39
repo: m3ue/m3u-editor
severity: medium
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: m3ue/m3u-editor, affected: '<= 0.14.9', patched: 0.14.10 }
fixes:
  - https://github.com/m3ue/m3u-editor/commit/58f736edcec67722a76032ac07674ef63603a0ec
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: sparkison, role: remediation_developer }
  - { login: sparkison, role: coordinator }
timeline:
  - { date: 2026-12-08, event: reported }
  - { date: 2026-12-15, event: triaged }
  - { date: 2026-12-15, event: patched }
  - { date: 2026-12-16, event: released, note: 0.14.10 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 0.14.10 release notes, url: 'https://github.com/m3ue/m3u-editor/releases/tag/v0.14.10' }
---

## Summary

Most outbound fetches of operator-supplied URLs go through `App\Support\PrivateNetworkGuard`, the SSRF control added for the logo proxy and the webhook post-process. The channel availability, stability-test and health-check endpoints skip it and fetch `url_custom ?? url` directly, so any authenticated user, including a non-admin who only owns channels, can make the server request an internal address and read the outcome.

## Proof of concept

As an ordinary user, create a channel, point its URL at an internal target, and call the availability endpoint:

```
PATCH channel/{id}              {"url_custom": "http://127.0.0.1:6379/"}
GET   channel/{id}/availability
```

`ChannelController::checkAvailability` sends a `HEAD` to that URL and returns `http_status`, `response_time_ms` and, on failure, the client `error` string, a reliable up/down, open-port and status oracle for anything the server can reach: loopback admin panels, RFC1918 hosts, or `169.254.169.254`.

## Details

`batchCheckAvailability` runs the same check across up to 50 channels in one call. `ChannelController::stabilityTest` and `Channel::probeStreamStats` (reached through `channel/{id}/health`) also hand the URL to `ffprobe`, which opens the connection itself and so ignores HTTP-client redirect handling as well. The `url` field is validated only with Laravel's format-level `url` rule, which accepts private and reserved addresses, and none of these paths re-check redirect hops the way the guard does. The same direct-fetch pattern recurs in the episode probe and the background scrubber/probe jobs, so the fix is to route these fetches through the existing guard.

## Impact

An authenticated non-admin can enumerate the host's internal network, service ports and metadata endpoints from the server's network position. This is the same weakness fixed in the logo proxy and webhook paths, left unguarded where channel URLs are fetched.

## Patches

Fixed in 0.14.10. Every stream check now goes through `PrivateNetworkGuard`, and only an admin's checks can reach private addresses, unless you set `ALLOW_PRIVATE_STREAM_CHECKS=true`.
