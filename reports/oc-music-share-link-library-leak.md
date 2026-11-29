---
title: 'Public share endpoint leaks owner''s entire library metadata'
summary: Anyone with a public link to one shared folder can walk file IDs and pull the titles, artists and cover art of the owner's whole music library.
ghsa: GHSA-c8wj-8p5h-r9g8
repo: nc-music/oc-music
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N
score: 4.3
cwes: [CWE-284, CWE-639]
ecosystem: self-hosted
packages:
  - { name: music, affected: 2.6.1, patched: 2.6.2 }
  - { name: music, affected: '>= 3.2.0', patched: 3.3.1 }
fixes:
  - https://github.com/nc-music/oc-music/commit/09a2db4ecd143d5f042b1a685b8e73edf03c7876
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: paulijar, role: remediation_developer }
timeline:
  - { date: 2026-11-02, event: reported }
  - { date: 2026-11-08, event: patched }
  - { date: 2026-11-08, event: released, note: 2.6.2 }
  - { date: 2026-11-08, event: published }
links:
  - { label: 2.6.2 release notes, url: 'https://github.com/nc-music/oc-music/releases/tag/v2.6.2' }
---

## Summary

The public folder-share endpoint `GET /api/share/{token}/{fileId}/info` (`ShareController::fileInfo`, a `@PublicPage`) resolves the shared folder from the token, then looks the caller-supplied `fileId` up against the share owner's whole indexed library rather than against that folder. So anyone holding a read-only link to one of the owner's folders, with no login, can read the title, artist and cover of every indexed track in the library by walking file IDs, well past the folder the link grants. The sibling `download` and `parsePlaylist` endpoints scope the same `fileId` to the shared folder; only `fileInfo` doesn't. Same access-control class as your published GHSA-7xgc-f6j5-h394, different path.

## Proof of concept

Say `alice` shares one folder as a read-only public link with token `TOKEN`, and her library also indexes tracks in other folders the link doesn't cover. An anonymous client asks for file info by ID:

```
curl 'https://host/index.php/apps/music/api/share/TOKEN/<fileId>/info'
```

Any `fileId` that is an indexed track of `alice` comes back as `{"title":"...","artist":"...","cover":"data:image/jpeg;base64,...","in_library":true}`, whether or not it sits under the shared folder; an ID that isn't one of her indexed tracks returns 404. File IDs are sequential integers, so walking the range pulls back the titles, artist names and cover images of her whole library, and tells the caller which of her files are indexed.

The cause is in `Scanner::getFileInfo`, which tries `getIndexedFileInfo` first. That helper calls `trackBusinessLayer->findByFileId($fileId, $userId)` (`TrackMapper::findByFileId` queries `user_id = ? AND file_id = ?`) and uses the `$containingFolder` argument only to fetch the cover, never to check the track is inside it. The `getUnindexedFileInfo` fallback does scope the file with `$containingFolder->getById($fileId)`, but it only runs when the indexed lookup finds nothing, so every indexed track skips the folder check.

## Impact

File contents aren't exposed - `download` is scoped correctly - so this is library metadata and cover art, not audio. The fix is to constrain the indexed lookup to the shared folder, the way `download`, `parsePlaylist` and the `getUnindexedFileInfo` path already do.
