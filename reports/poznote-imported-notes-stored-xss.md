---
title: Stored XSS on imported notes
summary: An imported or Git-synced note can run its own JavaScript as you the next time Poznote opens, without a click, and if you're an admin that means the whole instance.
ghsa: GHSA-xjh4-q36h-mcvv
repo: timothepoznanski/Poznote
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H
score: 8.8
cwes: [CWE-79]
ecosystem: self-hosted
packages:
  - { name: Poznote, affected: '<= 6.80.0', patched: 6.81.2 }
fixes:
  - https://github.com/timothepoznanski/Poznote/commit/aaafeec77a3f5be814ff67b7b7ef9fb641653c82
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: timothepoznanski, role: coordinator }
  - { login: timothepoznanski, role: remediation_developer }
timeline:
  - { date: 2026-09-08, event: reported }
  - { date: 2026-09-08, event: triaged }
  - { date: 2026-09-08, event: patched }
  - { date: 2026-09-09, event: released, note: 6.81.2 }
  - { date: 2026-09-09, event: published }
links:
  - { label: 6.81.2 release notes, url: 'https://github.com/timothepoznanski/Poznote/releases/tag/6.81.2' }
  - { label: 6.81.1-beta release notes, url: 'https://github.com/timothepoznanski/Poznote/releases/tag/6.81.1-beta' }
---

## Summary

Poznote doesn't clean JavaScript out of imported note HTML. This affects individual and ZIP imports, Git pulls and full backup restores. When you're logged in, the app displays that HTML directly. Its default screen opens the most recently updated note, so an imported payload can run on the next app load. You don't need to click the note.

An attacker needs you to import their file or pull it from a shared Git repository. They don't need a Poznote account. Automatic Git pulls still need your normal per-session sync approval.

---

## PoC

### 1. Save some bad HTML:

```html
<html>
  <body>
    <img src="x" onerror="alert('Stored XSS')">
  </body>
</html>
```

### 2. Import

Go to Settings --> Import --> import individual notes and upload it.

### 3. Reload Poznote

If the imported note is the newest, it opens and runs the alert.

---

## Impact

If you're an admin, one imported or synced note can compromise the whole instance on your next visit, without a click. The payload can read, change or delete every user's notes and attachments, create another admin, reset passwords and change instance settings. There's no separate password check. That access can survive removal of the note. Git sync or webhooks can keep sending data to the attacker.

The script uses your logged-in session. An HttpOnly cookie doesn't stop it - the browser includes it in API requests automatically. The CSP allows inline handlers and HTTPS image beacons. The payload can also create public share links and leak their short tokens, letting the attacker download full notes and attachments outside the CSP, without a beacon's size limit.

It can run again whenever the note auto-opens and copy itself into other notes, so deleting one note may not stop it. If you aren't an admin, the damage is limited to everything your account can access, including your notes, attachments and shares, plus account takeover.
