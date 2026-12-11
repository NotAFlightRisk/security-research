---
title: CSS url() sanitization bypass via escaped parentheses in Loofah
summary: Escaped parentheses get a url() past Loofah's CSS sanitiser, so a cleaned style attribute can still make a viewer's browser fetch an attacker's URL.
ghsa: GHSA-m3x9-938q-5767
cve: CVE-2026-126207
repo: flavorjones/loofah
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N
score: 4.7
cwes: [CWE-180, CWE-184]
ecosystem: rubygems
packages:
  - { name: loofah, affected: '< 2.25.3', patched: 2.25.3 }
fixes:
  - https://github.com/flavorjones/loofah/commit/b198a36e44c9c5408163ac50787825e8ca0b166b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: flavorjones, role: remediation_developer }
timeline:
  - { date: 2026-09-04, event: reported }
  - { date: 2026-09-13, event: triaged }
  - { date: 2026-11-02, event: patched }
  - { date: 2026-11-02, event: released, note: 2.25.3 }
  - { date: 2026-11-02, event: published }
  - { date: 2026-11-10, event: cve }
  - { date: 2026-11-12, event: reviewed }
links:
  - { label: 2.25.3 release notes, url: 'https://github.com/flavorjones/loofah/releases/tag/v2.25.3' }
---

## Summary

`Loofah::HTML5::Scrub.scrub_css` rejected any property whose top-level Crass tokens included a `:url` or `:bad_url`, and left `url` out of the allowed CSS functions. Both checks ran only against the first parse of the `style` attribute. When `scrub_css` rebuilt each property it emitted identifiers with their CSS escapes decoded, so parentheses written as escapes — `url\28 …\29` — hid the `url` token from the checks, and the rebuilt value was re-parsed into a live `url()` that nothing checked again. An escaped property name, six-digit escapes, escaped comments and escaped quotes all reached the same place.

## Impact

A sanitized `style` attribute could make a viewer's browser issue a request to an attacker-chosen URL. `list-style` fetches on render with no interaction, `cursor` on hover. That leaks the viewer's IP address, user agent and access timing, and can reach hosts routable only from the viewer's network. No script survives sanitization and the attacker cannot read the response, so the request itself is the whole impact.

Applications that sanitize user-supplied HTML with Loofah's default allowlist and display it to other people are affected.

## Mitigation

Upgrade to Loofah >= 2.25.3.

## Credit

Reported by NotAFlightRisk through GitHub's private vulnerability reporting.
