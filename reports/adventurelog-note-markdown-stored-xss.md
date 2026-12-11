---
title: 'Stored XSS in note markdown rendering ({@html} marked() without DOMPurify)'
summary: A note in a shared or public collection can carry its own JavaScript, which runs as whoever opens the collection, owners and logged-out visitors included.
ghsa: GHSA-884j-3wwv-x5c4
repo: seanmorley15/AdventureLog
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N
score: 7.3
cwes: [CWE-79, CWE-80]
ecosystem: self-hosted
packages:
  - { name: AdventureLog, affected: '<= 0.13.1', patched: 0.14.0 }
fixes:
  - https://github.com/seanmorley15/AdventureLog/commit/83d5145a3c1c040896d8e6b54c607e60793deb0a
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Dredsen, role: reporter }
  - { login: hackchang, role: reporter }
  - { login: seanmorley15, role: remediation_developer }
timeline:
  - { date: 2026-10-19, event: reported }
  - { date: 2026-11-11, event: triaged }
  - { date: 2026-11-11, event: patched }
  - { date: 2026-11-24, event: released, note: 0.14.0 }
  - { date: 2026-11-24, event: published }
links:
  - { label: 0.14.0 release notes, url: 'https://github.com/seanmorley15/AdventureLog/releases/tag/v0.14.0' }
---

## Summary

A note's markdown `content` is rendered with Svelte's `{@html}` through `marked()` with no HTML sanitiser, so a note can carry arbitrary HTML and JavaScript. Any registered user can store such a note, and because collections can be shared with other users or made public, the script runs in the browser of everyone who views the collection - a user it was shared with, the instance owner, or an anonymous visitor of a public collection.

## Proof of concept

Reproduced on the published `ghcr.io/seanmorley15/adventurelog:latest` image (v0.13.0), default configuration, with registration enabled (the default).

1. As any registered user, create a public collection, then store a note in it (the `content` is kept verbatim):

   `POST /api/notes` with `{"name":"x","content":"<img src=x onerror=\"document.title='XSS-'+document.domain\">","collection":"<collection-id>","is_public":true}`

2. Open `/collections/<collection-id>` as a different user, or while logged out, since the collection is public.
3. The note card renders the content with `{@html renderMarkdown(note.content || '')}`, `renderMarkdown` being `marked(...)` with no sanitiser, so the `<img>` is injected as live HTML and its `onerror` runs. In the PoC the viewer's `document.title` became `XSS-127.0.0.1`, confirming script execution in the viewer's session.

## Impact

Stored cross-site scripting that executes on the AdventureLog origin in the viewer's authenticated session, allowing session or API-key theft and actions taken as the victim. Victims include any user a collection is shared with, the instance owner when they open a collection a lower-privileged user shared with them, and any anonymous visitor of a public collection.

## Affected path

The note renders at `frontend/src/lib/components/cards/NoteCard.svelte` and `frontend/src/lib/components/NoteModal.svelte` call `marked()` with no sanitiser, while the sibling collection and location description renders (`frontend/src/routes/collections/[id]/+page.svelte`, `frontend/src/routes/locations/[id]/+page.svelte`) wrap the same `renderMarkdown` output in `DOMPurify.sanitize(...)`.

## Remediation

Sanitise the note render the way the other markdown fields already are, for example `{@html DOMPurify.sanitize(renderMarkdown(note.content || ''))}`.
