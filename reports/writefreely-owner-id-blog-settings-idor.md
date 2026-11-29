---
title: "Cross-User IDOR: users can change another user's blog settings"
summary: Any logged-in user on a multi-user WriteFreely instance can rewrite someone else's blog settings, CSS, visibility and reader password included, just by sending the owner's id.
ghsa: GHSA-7mmq-gh5f-97p3
repo: writefreely/writefreely
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L
score: 8.3
cwes: [CWE-639, CWE-915]
ecosystem: go
packages:
  - { name: github.com/writefreely/writefreely, affected: '<= 0.17.2', patched: 0.17.3 }
fixes:
  - https://github.com/writefreely/writefreely/commit/c9b7caf972a6e8c527c2bc78877b943d5b22246c
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: N0el4kLs, role: reporter }
  - { login: realtasty, role: reporter }
  - { login: squ11z1, role: reporter }
  - { login: thebaer, role: remediation_developer }
timeline:
  - { date: 2026-09-28, event: patched }
  - { date: 2026-10-18, event: reported }
  - { date: 2026-11-09, event: released, note: 0.17.3 }
  - { date: 2026-11-10, event: published }
links:
  - { label: 0.17.3 release notes, url: 'https://github.com/writefreely/writefreely/releases/tag/v0.17.3' }
---

## Summary

On a multi-user instance, any authenticated user can modify another user's blog (collection), including the instance administrator's, by putting an `OwnerID` field in the update request body. The handler picks the row to edit using that attacker-supplied owner id instead of the logged-in user's, so an ordinary account can rewrite the settings of a blog it doesn't own: title, description, custom CSS, signature, format and visibility, plus its reader password, Web Monetization payment pointer, fediverse verification link and newsletter settings. It can't take ownership of the blog, change its address, delete it, edit its posts or get into the owner's account.

## Proof of concept

Reproduced against the published `writefreely_0.17.2_linux_amd64` release (SQLite, multi-user), with two accounts: `victimblog` (user id 1) and `attackerblog`. The victim's blog is set to private and holds a private post, so it isn't readable while logged out.

Using only their own access token, the attacker sends one request:

`POST /api/collections/victimblog` with body `{"OwnerID":1,"public":1}`

The server returns 200 and the collection flips to public, so an anonymous `GET /victimblog/` then returns the private post. A body like `{"OwnerID":1,"title":"...","style_sheet":"..."}` rewrites the title and CSS instead. The owner id isn't a secret: it's a small sequential integer, and the endpoint is an oracle (a wrong id gives 401, the correct one 200), so you find it by counting up from 1.

## Impact

Cross-user control of any blog's settings on a multi-user instance from one ordinary account: deface any blog (title, description, and the CSS served to every reader), read private posts by flipping a collection to public, or lock a protected collection's readers out by setting its password. On instances with open registration anyone can sign up and do this, and the blog's owner doesn't need to do anything. Single-user instances aren't affected, as long as there are no other users on them.

`SubmittedCollection.OwnerID` is missing the `json:"-"`/`schema:"-"` tag that the struct's other sensitive fields carry, so the decoder overwrites the preset `OwnerID = u.ID` with the request body and the handler never re-checks it before the update.
