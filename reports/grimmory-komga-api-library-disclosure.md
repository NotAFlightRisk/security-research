---
title: Komga-compatible API has Incorrect Access Control
summary: Any Grimmory user with OPDS access can list every library, book and series on the server through the Komga API, file paths included, even ones they haven't been given.
ghsa: GHSA-g6j8-cfr8-wcqj
repo: grimmory-tools/grimmory
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
score: 4.3
cwes: [CWE-200, CWE-639]
kind: access-control
ecosystem: self-hosted
packages:
  - { name: grimmory, affected: '<= 3.6.0' }
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: imnotjames, role: coordinator }
timeline:
  - { date: 2026-10-06, event: reported }
  - { date: 2026-12-05, event: triaged }
  - { date: 2026-12-12, event: published }
---

## Status

There's no fix yet. The published range stops at 3.6.0 because that was the latest release when the advisory came out, but the code in 3.7.0 (20 December 2026) still lists every library and book without checking who's asking. Until that changes, turning the Komga API off is the way round it.

## Summary

The Komga-compatible API's listing and detail endpoints apply no per-user access control, unlike the main API and the OPDS API. `KomgaController` passes straight through to `KomgaService.getAllLibraries()`, `getAllBooks()`, `getBookById()` and the series methods, which query the repositories with no user or library filter (`findAll()` / `findAllWithMetadataPaged()`). Only the content-serving endpoints (page image, file download, thumbnail) call `validateBookContentAccess`. So any non-admin user with OPDS access can read every library, book and series on the server, including libraries they are not assigned to and content behind restrictions, plus each library's server filesystem path.

## Proof of concept

On a stock instance (`ghcr.io/grimmory-tools/grimmory:latest`) the admin enables the Komga API (its documented opt-in for Komga/Mihon sync) and creates a library plus an ordinary user with OPDS access and no library assigned. That user then:

```
# self-provision a Komga credential (allowed for any OPDS user)
curl -XPOST $B/api/v2/opds-users -H "Authorization: Bearer $USER_JWT" -d '{"username":"k","password":"kpass123"}'

# main API: correctly sees nothing
curl $B/api/v1/libraries -H "Authorization: Bearer $USER_JWT"      # -> []

# Komga API: sees the lot, including the filesystem path
curl -u k:kpass123 $B/komga/api/v1/libraries
# -> [{"id":"1","name":"Secret Library","root":"/books/secret", ...}]
```

The same user reading `/komga/api/v1/books` and `/v1/books/{id}` gets metadata for books in libraries it was never granted.

## Impact

Cross-tenant disclosure of library layout, book and series metadata, and server filesystem paths to any account with OPDS access, bypassing the per-user library assignment and content restrictions enforced everywhere else. Content bytes stay protected (those endpoints check access), so this is metadata and path disclosure, honest medium. The fix is to apply the same `validateBookContentAccess` / library scoping the content endpoints and the OPDS service already use.

## Mitigation

Disable the Komga-Compatible API in the Grimmory settings.
