---
title: SSRF filter bypass reaches internal and metadata addresses
summary: Any server Smithereen federates with can make it fetch cloud metadata, loopback or private network addresses, because link-local addresses and redirects got past its SSRF filter.
ghsa: GHSA-fwhq-wcr7-f4j9
repo: grishka/Smithereen
severity: low
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: grishka/Smithereen, affected: '<= 1.1.0', patched: 1.1.1 }
fixes:
  - https://github.com/grishka/Smithereen/commit/a9f83d7445f08873469bad54283b179cb8590721
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: grishka, role: remediation_developer }
  - { login: grishka, role: coordinator }
timeline:
  - { date: 2026-11-12, event: reported }
  - { date: 2026-11-13, event: triaged }
  - { date: 2026-12-07, event: patched }
  - { date: 2026-12-07, event: published }
links:
  - { label: Related advisory on the keyId fetch, url: 'https://github.com/grishka/Smithereen/security/advisories/GHSA-x4vg-hh86-3vg4' }
---

## Summary

Smithereen fetches remote URLs through a shared HTTP client whose `checkNotLocalIP` guard is meant to stop server-side requests to internal addresses, but it rejects an IP only when `isLoopbackAddress()` or `isSiteLocalAddress()` is true. Link-local addresses are not in either set, so `169.254.169.254` (the AWS/GCP/Azure cloud metadata endpoint) and the rest of `169.254.0.0/16` pass the check. The guard is also applied only to the first request URL, so a permitted public host that redirects to an internal address is followed anyway. A federated peer can make the server issue requests to its own loopback, private network and metadata endpoint, defeating the protection.

## Details

`ExtendedHttpClient.checkNotLocalIP` (`src/main/java/smithereen/http/ExtendedHttpClient.java:148`) resolves the request host and throws only if an address `isLoopbackAddress()` or `isSiteLocalAddress()`. In `java.net.InetAddress` those two predicates cover `127.0.0.0/8`, `::1`, the IPv4 RFC1918 ranges and IPv6 `fec0::/10`, but not IPv4 link-local `169.254.0.0/16`, IPv6 link-local `fe80::/10`, IPv6 unique-local `fc00::/7`, or `0.0.0.0`. The missing predicate is `isLinkLocalAddress()`, so a host that resolves to `169.254.169.254` is not blocked.

The shared client `ActivityPub.httpClient` is built with `Redirect.NORMAL` (`src/main/java/smithereen/activitypub/ActivityPub.java:121`). The guard runs once, on the initial request URI inside `send()`; the underlying JDK client follows `3xx` redirects internally without re-entering the wrapper, so `checkNotLocalIP` never sees the redirect target. A permitted public host answering `302 Location: http://127.0.0.1:<port>/` is therefore fetched. The check also re-resolves the host for the real connection rather than pinning the address it validated, and ignores a failed check-time lookup (`ExtendedHttpClient.java:157`).

## Proof of concept

The server fetches attacker-supplied URLs through this client while handling federation. Receiving an `Announce`, `Add` or `Invite` from a remote actor resolves the referenced object by fetching it (`ActivityPubRoutes.java:1049`, `allowFetching=true`), and cached remote media is fetched the same way (`MediaCache.downloadAndPut`, `MediaCache.java:207`, via `ActivityPub.httpClient.send`).

1. Stand up any ActivityPub server that federates with the target and sign activities as one of its actors (ordinary federation).
2. Send an `Announce` whose `object` is `http://169.254.169.254/latest/meta-data/`. The target resolves it through `ActivityPub.httpClient`; `checkNotLocalIP` sees a link-local address, does not block it, and the request reaches the metadata endpoint.
3. To reach a loopback or private address that the direct check would block, point the fetched URL at an attacker-controlled public host that replies `302 Location: http://127.0.0.1:<port>/`. The redirect is followed without re-checking.

## Impact

Any federated peer can drive the server into making HTTP requests to loopback, to RFC1918 hosts on its network, and to the `169.254.169.254` cloud metadata endpoint, bypassing the SSRF protection the code already tries to enforce. This exposes internal-only services and, on cloud deployments, the instance metadata service.
