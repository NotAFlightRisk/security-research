---
title: Authenticated SSRF via Letterboxd diary CSV import
summary: Any Movary user can upload a Letterboxd diary with an internal address in it, and the server goes and fetches it, cloud metadata and all. They don't get to see the reply, though.
ghsa: GHSA-f3xp-56vw-qmpq
repo: leepeuker/movary
severity: medium
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: leepeuker/movary, affected: '<= 0.84.1', patched: '>= 0.84.2' }
fixes:
  - https://github.com/leepeuker/movary/pull/1043
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: m0nk3ygod, role: reporter }
  - { login: leepeuker, role: remediation_developer }
  - { login: leepeuker, role: coordinator }
timeline:
  - { date: 2026-10-23, event: reported }
  - { date: 2026-10-23, event: triaged }
  - { date: 2026-12-20, event: patched }
  - { date: 2026-12-20, event: released, note: 0.84.2 }
  - { date: 2026-12-20, event: published }
links:
  - { label: 0.84.2 release notes, url: 'https://github.com/leepeuker/movary/releases/tag/0.84.2' }
  - { label: The Jellyfin and Plex advisory, url: 'https://github.com/leepeuker/movary/security/advisories/GHSA-4cpq-xg9v-36cj' }
  - { label: The earlier Jellyfin advisory, url: 'https://github.com/leepeuker/movary/security/advisories/GHSA-2m2v-v563-qqvj' }
---

## Summary

Any authenticated Movary user can make the server send an HTTP request to a URL they fully control, by uploading a Letterboxd diary CSV whose `Letterboxd URI` column points at an internal address. Jellyfin and Plex were hardened against SSRF (GHSA-4cpq-xg9v-36cj, GHSA-2m2v-v563-qqvj) by routing their requests through a validating client, but the Letterboxd import uses a plain Guzzle client with no such check, so that fix doesn't cover this path.

## Proof of concept

1. As a normal (non-admin) user, save a one-row diary CSV with headers `Name`, `Letterboxd URI`, `Watched Date`, and set the URI to an internal target, e.g. `http://169.254.169.254/latest/meta-data/`.
2. Upload it through the Letterboxd diary import, `POST /jobs/schedule/letterboxd-diary-sync` (guarded only by `UserIsAuthenticated`). The only validation is that those three columns are non-empty; the URI value is never checked.
3. When the queued job runs, the worker reads the `Letterboxd URI` column verbatim and, on a cache miss, passes it to `LetterboxdWebScrapper::scrapeLetterboxIdByDiaryUri`, which calls `$httpClient->get($uri)` on your URL (`src/Api/Letterboxd/LetterboxdWebScrapper.php:20`).
4. That client is the concrete `GuzzleHttp\Client`, which has no container binding (`bootstrap.php` defines only `Psr\Http\Client\ClientInterface`), so the autowired instance is a default `new Client()`: redirects followed, any scheme/host/port, no private-IP block.

## Impact

The worker makes an attacker-directed GET to arbitrary internal hosts, ports and cloud metadata (e.g. the AWS IMDS) from the deployment's network position. It's blind, since the body is scraped for a Letterboxd id and otherwise discarded, so it's an internal reachability and probing primitive rather than a data read. The Mastodon posting path (`MastodonApi`) has the same gap through the same client. The attacker needs a normal authenticated account, which matches the threat model of the two existing Jellyfin/Plex SSRF advisories.


## Patches

Fixed in 0.84.2. The Letterboxd import and Mastodon posting both go through the same checked client as Jellyfin and Plex now, which won't connect to private or reserved addresses. The import still follows redirects, as Letterboxd's short links need them, but only five of them, and each one gets the same check. Mastodon posting doesn't follow any.

There's no allowlist for this one, so Movary can't post to a Mastodon server on a private address any more.
