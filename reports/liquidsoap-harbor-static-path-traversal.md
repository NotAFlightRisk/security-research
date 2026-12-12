---
title: Unauthenticated path traversal in harbor's static file handler
summary: A request with ../ in its path gets back any file Liquidsoap can read, such as scripts with stream passwords in them, from any server that uses harbor to serve files or HLS.
ghsa: GHSA-x4w9-8j53-cv66
repo: savonet/liquidsoap
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
score: 7.5
cwes: [CWE-22]
ecosystem: self-hosted
packages:
  - { name: liquidsoap, affected: '<= 2.4.6', patched: 2.4.7 }
fixes:
  - https://github.com/savonet/liquidsoap/commit/c586c0e8695b35cb42f01fd4f7f930a7ac343c52
  - https://github.com/savonet/liquidsoap/commit/3d4526527ef927dd1e63274db4abb8e0cb32bc9f
  - https://github.com/savonet/liquidsoap/pull/5769
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: toots, role: remediation_developer }
  - { login: toots, role: coordinator }
timeline:
  - { date: 2026-10-15, event: reported }
  - { date: 2026-12-05, event: patched }
  - { date: 2026-12-05, event: released, note: 2.4.7 }
  - { date: 2026-12-05, event: published }
links:
  - { label: Liquidsoap advisory LSA-2026-002, url: 'https://www.liquidsoap.info/security/LSA-2026-002/' }
  - { label: 2.4.7 release notes, url: 'https://github.com/savonet/liquidsoap/releases/tag/v2.4.7' }
---

## Summary

liquidsoap's harbor static file server serves a file named by the raw request path without keeping it inside the directory the operator meant to share, so an unauthenticated remote client can read any file the liquidsoap process can open by sending a path that contains `../`. This reaches users through `harbor.http.static` and through `output.harbor.hls`, which builds on it. Harbor listens on `0.0.0.0` and the handler is registered for every path under the default `path="/"`, so any instance that serves HLS or static files over harbor is exposed.

## Proof of concept

Reproduced against the published `savonet/liquidsoap:v2.4.6` Docker image, serving `/served` with the same handler `output.harbor.hls` uses (default `path="/"`, default port 8000):

```
output.dummy(fallible=true, sine())
harbor.http.static(port=8000, path="/", "/served")
```

A normal request returns a served file, and a request carrying `../` walks out of it:

```
curl --path-as-is http://host:8000/hello.txt                       # the served file
curl --path-as-is http://host:8000/../../../../../../etc/passwd    # the host's /etc/passwd
curl --path-as-is http://host:8000/%2e%2e/%2e%2e/%2e%2e/etc/passwd # same, percent-encoded
```

Both traversal forms returned `/etc/passwd`. The handler in `src/libs/http.liq` computes `fname = path.concat(directory, url.decode(string.residual(prefix=basepath, request.path)))` and hands it straight to `file.read`; `path.concat` is a plain string join and nothing normalises or contains the `..` segments. Because the percent-decode happens after the prefix is stripped, the `%2e%2e` form also works, so a reverse proxy that collapses literal `../` does not prevent it.

## Impact

Any client that can reach the harbor port reads arbitrary files the liquidsoap process can open - configuration holding stream and Icecast credentials, TLS private keys, and the like - without authentication. Only deployments that serve files over harbor (`harbor.http.static` or `output.harbor.hls`) are affected; a bare `input.harbor` source is not.

## Fix

Fixed in [Liquidsoap 2.4.7](https://github.com/savonet/liquidsoap/releases/tag/v2.4.7). See [LSA-2026-002](https://www.liquidsoap.info/security/LSA-2026-002/) for how to check whether you are affected and what to do if you cannot update.
