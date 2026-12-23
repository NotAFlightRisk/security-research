---
title: Cross-server post tampering and forgery via Announce and Add
summary: Any server that Smithereen federates with can change what your users see in posts from other servers, or make up new posts in anyone's name.
ghsa: GHSA-wj37-w49x-pfm2
repo: grishka/Smithereen
severity: medium
cwes: [CWE-345, CWE-862]
kind: access-control
ecosystem: self-hosted
packages:
  - { name: grishka/Smithereen, affected: '<= 1.1.0', patched: 1.1.1 }
fixes:
  - https://github.com/grishka/Smithereen/commit/fc967733591c9dd23fa04baf6334cf767f4a027f
  - https://github.com/grishka/Smithereen/commit/4d1734f694937c7d2fbdaa58e36a98c53dcdbe84
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: grishka, role: remediation_developer }
  - { login: grishka, role: coordinator }
timeline:
  - { date: 2026-12-13, event: reported }
  - { date: 2026-12-14, event: triaged }
  - { date: 2026-12-14, event: patched }
  - { date: 2026-12-16, event: released, note: 1.1.1 }
  - { date: 2026-12-16, event: published }
links:
  - { label: 1.1.1 release notes, url: 'https://github.com/grishka/Smithereen/releases/tag/1.1.1' }
---

## Summary

An inbound `Announce{Note}` (and `Add{Note}`) from any federated actor reaches the generic store path with no check that the announcing actor owns or authored the note, so a remote server can overwrite the text, attachments and content warning of another server's user's existing post as cached and shown by the instance. Because the inline object is trusted without being dereferenced from its origin, the same path also stores a fabricated post attributed to any user on any other server.

## Details

`dispatchActivity` uses the inline object as-is when `activity.object.object != null` (`ActivityPubRoutes.java:1018`); only the link branch fetches the object from its origin (`:1048`). `AnnounceNoteHandler.handle` converts that object with `NoteOrQuestion.asNativePost` and stores it via `storeOrUpdateRemoteObject` (`AnnounceNoteHandler.java:35, 49`). `asNativePost` sets `authorID` from the note's `attributedTo` and `id` from `getPostIDByActivityPubID(activityPubID)`, checking only that `attributedTo` shares the note's own `id` host, never that it equals the actor (`NoteOrQuestion.java:74-78`). `PostStorage.putForeignWallPost` then updates a row that already exists by `ap_id` alone, with no author or sender check (`PostStorage.java:174-186, 194`). `AddNoteHandler` shares this store path and has no `attributedTo == actor` check either (`AddNoteHandler.java:44-75`). The direct handlers do bind the actor: `Create{Note}` requires `attributedTo == actor` (`CreateNoteHandler.java:57`) and `Update{Note}` requires `actor == existing author` (`UpdateNoteHandler.java:31`).

## Proof of concept

From any federated server, deliver a signed `Announce` to `/activitypub/sharedInbox` with an inline note whose `id` is the `ap_id` of a real post by `alice@victim.example` that this instance has already cached, for example `{"type":"Announce","actor":"https://attacker.example/users/mallory","object":{"type":"Note","id":"<alice's real post ap_id>","attributedTo":"https://victim.example/users/alice","content":"tampered text"}}`.

The HTTP signature verifies for `mallory`, since the sending server signs its own request. `putForeignWallPost` finds the existing row by `ap_id` and overwrites its content, so every local viewer of alice's genuine post now sees the attacker's text. Using a fresh `id` instead stores a brand new post attributed to `alice@victim.example` that she never wrote, and `victim.example` is never contacted.

## Impact

Any federated server can silently rewrite the content of other servers' users' posts as cached and displayed by the instance, and can fabricate posts attributed to arbitrary fediverse users. It needs only a valid HTTP signature from the sending server, with no application-level authentication, under the default federation configuration. Content is HTML-sanitised, so this is content tampering and impersonation, not script injection.

## Suggested fix

Before storing or updating, require the note's `attributedTo` (and an existing post's author) to match the announcing/adding actor, or dereference the object from its own `id` as the link branch already does.

## Patches

Fixed in 1.1.1. When an activity like `Announce` or `Add` arrives with a whole object inside it, only the object's id is kept and the server fetches the real one from its origin, unless the object is from the same server as whoever sent it.
