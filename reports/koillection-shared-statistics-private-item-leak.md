---
title: 'Public/unauthenticated /user/{username}/statistics page leaks private-item counts and activity timing via native SQL queries that bypass the visibility filter'
summary: Anyone, logged in or not, can open a public profile's statistics page and see how many private items its owner has and when each one was added.
ghsa: GHSA-8g74-7x2p-wc6m
repo: benjaminjonard/koillection
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
score: 5.3
cwes: [CWE-862, CWE-863]
ecosystem: packagist
packages:
  - { name: koillection/koillection, affected: '< 1.8.5', patched: 1.8.5 }
fixes:
  - https://github.com/benjaminjonard/koillection/commit/f58518ee7ca6aa536cf8ce71026cc872ca82115e
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: furkan-arslan-sec, role: reporter }
  - { login: benjaminjonard, role: remediation_developer }
timeline:
  - { date: 2026-10-04, event: reported }
  - { date: 2026-10-26, event: patched }
  - { date: 2026-10-27, event: released, note: 1.8.5 }
  - { date: 2026-11-12, event: published }
links:
  - { label: 1.8.5 release notes, url: 'https://github.com/benjaminjonard/koillection/releases/tag/1.8.5' }
---

## Summary

The shared statistics page `/user/{username}/statistics` is public (the `^/user` prefix is `PUBLIC_ACCESS`), but its figures are built with raw SQL scoped only by `owner_id`, with no visibility check. An anonymous visitor to a public-profile user gets that user's exact counts of collections, items, tags and signatures, plus the per-hour, per-weekday, per-month and per-day creation timeline of every item, including the collections and items the owner marked private. The collection tree on the same page goes through the ORM and is correctly empty for that viewer, so one page hides the private records through one path and leaks them through another.

## Proof of concept

Ran the published image `koillection/koillection:1.8.4` against Postgres, then as one normal user:

1. Set profile visibility to `public` in Settings; statistics is on by default.
2. Created a `private` collection `SecretStuff` with one `private` item `SecretItem`.
3. Logged out and requested, with no cookies, `GET /user/<username>/statistics`.

The anonymous response showed `1 collection` and `1 item` in the counters, and the chart payloads carried the item's activity timing (`"2026-10-04":1`, weekday Sun = 1, item evolution `04/10/2026:1`). The tree was `{"id":"","name":"","children":[]}` and the anonymous `/user/<username>/collections` browse did not list `SecretStuff`, so only the statistics SQL exposed the private records.

The queries with no visibility clause are `UserRepository::getCounters` (src/Repository/UserRepository.php:38), `CalendarBuilder::buildItemCalendar` (src/Service/Graph/CalendarBuilder.php:18) and the five `ChartBuilder` methods (src/Service/Graph/ChartBuilder.php, each `FROM koi_item WHERE owner_id = ?`). All run through `createNativeQuery`, which the per-request Doctrine visibility filter does not touch.

## Impact

An unauthenticated visitor learns the size and full activity history of any public-profile user's library, including the records that user kept private. It is aggregate counts and timestamps, not item contents.
