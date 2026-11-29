---
title: URL scheme imports tokens without confirmation, bypassing App Lock
summary: A link from another app can plant tokens in your Autheris vault without asking, even with App Lock on, including a pinned lookalike of a real account.
ghsa: GHSA-75h3-q43q-9338
repo: Nerdykidtech/Autheris
severity: medium
cwes: [CWE-939]
ecosystem: apps
packages:
  - { name: Autheris, affected: '<= 2.7', patched: '2.8' }
fixes:
  - https://github.com/Nerdykidtech/Autheris/commit/98652269bcad2db587d34b75e1f1bc39e6371bed
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Nerdykidtech, role: coordinator }
  - { login: Nerdykidtech, role: remediation_developer }
timeline:
  - { date: 2026-10-02, event: reported }
  - { date: 2026-10-02, event: patched }
  - { date: 2026-10-02, event: published }
---

## Summary

Opening an `autheris://import`, `otpauth://` or `otpauth-migration://` link adds tokens to the vault without the app asking first, and it still works while App Lock is on. The URL handler in `Vaultic/AutherisApp.swift` (line 98) sits outside the lock check, and `ImportConfirmationView` starts importing as soon as it appears - its Import/ Cancel view is never actualy shown.

## Proof of concept

Turn App Lock on, leave the app locked, then open this link:

```
xcrun simctl openurl booted "autheris://import?data=W3siaWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJsYWJlbCI6IkdpdEh1YiAiLCJhY2NvdW50IjoieW91QGV4YW1wbGUuY29tIiwic2VjcmV0IjoiSkJTV1kzRFBFSFBLM1BYUCIsImlzUGlubmVkIjp0cnVlfV0"
```

The `data` value is just this JSON, base64 encoded:

```json
[{"id":"11111111-2222-3333-4444-555555555555","label":"GitHub ","account":"you@example.com","secret":"JBSWY3DPEHPK3PXP","isPinned":true}]
```

Get past the lock screen and there's a pinned "GitHub " entry in the list that you never added. Another installed app can open the link with no prompt at all. From a browser, you'd have to accept the system "Open in Autheris?" prompt first. No jailbreak or physical access needed.

## Impact

Someone can plant entries in the vault, including a pinned lookalike of a real account that differs only by something like a trailing space. If iCloud Sync is on or the watch app is installed, the planted entries spread there too. No secrets leak, so it's at the lower end.

Showing the existing Import/ Cancel screen before importing, adding the same confirmation for the two `otpauth` paths, and holding incoming links untill the app is unlocked should sort it.
