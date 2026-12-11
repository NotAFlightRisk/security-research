---
title: 'Unauthenticated privacynotes:// deep link substitutes a native user''s account and wipes local data'
summary: A crafted privacynotes:// link opened on your device signs the app into the attacker's account, so your new notes sync to them, and it can wipe your local data on the way.
ghsa: GHSA-mxc4-qf2j-q5xq
repo: LifetimeLabsHQ/PrivacyNotes.app
severity: high
cvss: CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H
score: 7.8
cwes: [CWE-346, CWE-384]
ecosystem: apps
packages:
  - { name: PrivacyNotes, affected: '< 0.507.5', patched: 0.507.5 }
fixes:
  - https://github.com/LifetimeLabsHQ/PrivacyNotes.app/commit/8bef135e7d8fda02b8c2faa409eb23d777080b26
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: lissy93, role: finder }
  - { login: LifetimeLabsDev, role: coordinator }
  - { login: LifetimeLabsDev, role: remediation_developer }
timeline:
  - { date: 2026-09-08, event: reported }
  - { date: 2026-09-08, event: triaged }
  - { date: 2026-09-08, event: patched }
  - { date: 2026-09-08, event: released, note: 0.507.5 }
  - { date: 2026-09-17, event: published }
links:
  - { label: 0.507.5 release notes, url: 'https://github.com/LifetimeLabsHQ/PrivacyNotes.app/releases/tag/v0.507.5' }
---

## Summary

Native builds of PrivacyNotes for macOS, Windows, Linux, Android and iOS register the `privacynotes://` URL scheme. The OAuth callback handler treated any such URL carrying session tokens as a completed sign-in. Nothing bound the callback to a sign-in the app had started, and two of the three delivery paths did not check whether a user was already signed in.

An attacker who could get a crafted link opened on the device could therefore switch the app to an account of their choosing. That required delivering the link to the user. It was not reachable passively.

## Not affected

- Web builds. The handler that installs a session is registered only on the signed-out boot path.
- Existing notes. They stay encrypted under the owner's key and behind the server's access rules, and could not be read.

## Impact

The app would be signed into the sender's account, so anything written afterwards was encrypted under that account's key and synced to it.

Because the incoming account differed from the device owner's, the app cleared local data before the incoming sign-in finished, and did not restore it if that sign-in failed. For a user who had enabled the app lock, or who had never written down their recovery phrase, the stored phrase was the only copy on that device.

## Patches

Fixed in 0.507.5, by two changes released as 0.507.2 and 0.507.3:

- The callback handler now consumes a pending sign-in marker before it does anything else. It acts on a `privacynotes://` URL only when the app itself started an OAuth sign-in on that install within the last ten minutes, at most once per sign-in, and never while a phrase is already stored.
- Every OAuth flow now uses PKCE. The native handler exchanges a one-time code that only the install holding the matching verifier can redeem, and no longer reads session tokens out of a URL at all. This also closes a case the report did not name, where another application registering the same URL scheme could capture tokens during a legitimate sign-in.

macOS, Windows, Linux, Android and iOS all serve 0.507.5 or later, and the required-update floor is set to 0.507.5 on every channel that has one.

## Credit

Reported privately by @NotAFlightRisk. The report traced the defect from published source, cited it precisely, and proposed a fix matching a guard already used elsewhere in the app.
