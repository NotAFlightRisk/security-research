---
title: Recursive folder deletion bypasses nested path permissions
summary: Someone who's been blocked from changing a folder in go-drive can still delete it, along with everything in it, by deleting the folder above.
ghsa: GHSA-628m-qh83-ff2p
repo: devld/go-drive
severity: medium
cwes: [CWE-863]
ecosystem: self-hosted
packages:
  - { name: go-drive, affected: '< 0.18.2', patched: 0.18.2 }
fixes:
  - https://github.com/devld/go-drive/commit/338c3d3e718a888b55b48705c76bb71cdac9499f
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: devld, role: remediation_developer }
  - { login: devld, role: coordinator }
timeline:
  - { date: 2026-10-18, event: reported }
  - { date: 2026-12-16, event: patched }
  - { date: 2026-12-17, event: released, note: 0.18.2 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 0.18.2 release notes, url: 'https://github.com/devld/go-drive/releases/tag/v0.18.2' }
---

## Summary

A signed-in user with write permission on a folder can delete it, and go-drive recursively removes everything inside, including child items an admin has explicitly made read-only with a per-path permission rule. The delete path never checks the permissions of the descendants it's about to destroy, so a restriction that correctly blocks a direct delete or a move of the same item is lost when its parent folder is deleted.

## Proof of concept

Reproduced against the published image `devld/go-drive:latest` (built 2026-10-17, >= v0.18.0), default SQLite config.

1. As admin (admin/123456): add a local `fs` drive `team`, a group `users`, and a user `bob` in that group.
2. Grant `g:users` read-write on `team`, and add a second rule rejecting write for `g:users` on `team/sub/locked`.
3. As admin, create `team/sub/locked/secret.txt`.
4. As bob, `POST /delete?path=team/sub/locked` is refused (permission denied), and `POST /move?from=team/sub&to=team/moved` is refused ("appropriate permission for the subfolders").
5. As bob, `POST /delete?path=team/sub` succeeds. `team/sub/locked/secret.txt` is gone (admin `stat` returns 404).

So bob cannot delete or move the protected folder directly, but deletes it by deleting its parent.

## Impact

Any user with write on a parent folder can destroy descendants they've been explicitly denied, which undoes the read-only or protected-subfolder use of per-path permissions in a multi-user setup. In `drive/permission_wrapper.go`, `Delete` calls only `requirePathAndParentWritable`, while `Move` and `Copy` also call `requireDescendantPermission`. The backend delete is recursive (`os.RemoveAll` for the fs drive, a batch delete for s3), so the gap is the same whatever the backend. Integrity only: there's no read of protected content, and it needs an admin to have set a restrictive sub-rule. The fix is to run the same `requireDescendantPermission` check in `Delete`.

## Patches

Fixed in 0.18.2. go-drive now checks permissions throughout the affected folder tree before deleting it. If a protected path lacks the required permissions, the entire deletion is rejected.
