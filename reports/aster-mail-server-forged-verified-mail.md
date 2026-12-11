---
title: Server can forge end-to-end mail from any Aster user
summary: A malicious or compromised Aster server could send you mail that looks like it came from any Aster user, complete with the end-to-end verified badge.
ghsa: GHSA-4v9r-jf97-w799
repo: Aster-Privacy/Aster-Mail
severity: high
cwes: [CWE-345]
ecosystem: apps
packages:
  - { name: Aster-Privacy/Aster-Mail, affected: '< 1.4.82', patched: 1.4.82 }
fixes:
  - https://github.com/Aster-Privacy/Aster-Mail/pull/850
  - https://github.com/Aster-Privacy/Aster-Mail/pull/852
  - https://github.com/Aster-Privacy/Aster-Mail/pull/857
  - https://github.com/Aster-Privacy/Aster-Mail/pull/858
  - https://github.com/Aster-Privacy/Aster-Mail/pull/859
  - https://github.com/Aster-Privacy/Aster-Mail/pull/1026
  - https://github.com/Aster-Privacy/Aster-Mail/pull/1029
  - https://github.com/Aster-Privacy/Aster-Mail/pull/1043
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: findleyl, role: remediation_developer }
timeline:
  - { date: 2026-10-23, event: reported }
  - { date: 2026-10-23, event: triaged }
  - { date: 2026-11-11, event: patched }
  - { date: 2026-11-12, event: released, note: 1.4.82 }
  - { date: 2026-11-12, event: published }
links:
  - { label: 1.4.82 release notes, url: 'https://github.com/Aster-Privacy/Aster-Mail/releases/tag/v1.4.82' }
---

## Summary

Aster-to-Aster mail uses a Double Ratchet, and the client shows a "verified, only you and the sender can read this" badge. Nothing ties a decrypted message to the real sender in a way the Aster server can't control: the badge comes from a successful decrypt alone, the sender-identity check is thrown away on the main path, and the check itself trusts the server's own key directory. A malicious or compromised server can send a first-contact message that decrypts, is attributed to any Aster user, and shows as verified.

## Proof of concept

`is_ratchet_verified_body` (utils/email_crypto.ts) sets `e2e_verified` for any ratchet envelope that decrypts to real plaintext. It never looks at the sender's identity key, and preload_cache.ts assigns that result straight to the badge.

In `attempt_ratchet_decrypt` the result of `authenticate_sender_identity` is discarded (ratchet_decrypt.ts:242).

In `decrypt_ratchet_for_recipient` the status is read, but it only blocks on `"mismatch"` and only once every decrypt attempt has already failed, so a first-chain bootstrap that `init_receiver_from_bootstrap` decrypts is returned before any check runs.

`authenticate_sender_identity` (sender_identity_authentication.ts) resolves the published identity via `fetch_ratchet_identity`, `fetch_prekey_bundle` and `fetch_published_identity_history`, all served by Aster, so the server can publish its own key as the sender's and the check returns "verified".

The send path blocks when a recipient's key fingerprint changes (offline_queue.ts, `find_key_fingerprint_changes`); the receive path has no equivalent and only calls `detect_identity_pin_drift` fire-and-forget.

## Impact

A server holding a recipient's published prekeys (it serves them) can build an X3DH bootstrap under its own identity key, label it as any Aster user, and publish a matching directory entry. The client decrypts it, attributes it to the impersonated user, and shows the end-to-end verified badge. There is no out-of-band key check to fall back on, so the forgery isn't detectable from the client.

## Fix

We fixed this in two stages.

**Sender continuity (1.4.77, with a follow-up in 1.4.80).** A message between two Aster users is no longer shown as verified because it decrypted. The client now saves the sender's identity key at the handshake and keeps it with the session, and every later message in that session is checked against that saved key and against the keys the client has seen for that sender before. That includes cached messages that get settled later. If the key is different from the one on record, the message is marked as not verified and the user gets a notice that they have to acknowledge. In 1.4.80 we limited trust in your own key to your own addresses. Changes: #850, #852, #857, #858, #859.

**Saved key checks and labels (1.4.82).** After the first stage, a sender's key could still be accepted based on what the server returned at that moment instead of the key the client had saved for that sender, and that the sender label could read as verified when the client had not confirmed the sender itself. From 1.4.82, sender keys are checked against the saved contact key, and the sender state is worked out again when you open a message instead of being read from the list cache. Different spellings of the same address resolve to the same saved key. If a saved key can't be read on the device, a received message isn't shown as verified, and the client asks before it sends to that contact. The label that our servers set for a checked sending domain now reads "Verified domain", and the message details show the encryption state and the sender state separately. Changes: #1026, #1029, #1043.

Mail is still delivered and still opens in every case, and the only thing that changes is the verified state.

## Versions

- Web app: fixed as of November 12, 2026.
- Desktop app: 1.4.82 and later. The app updates itself unless automatic updates are turned off.
- Android app: 1.0.14 and later has the first stage. 1.0.26 and later has both stages.
- iOS app: the current build has the first stage. The second stage isn't in a released iOS build yet.

## Limits of the fix

This is trust on first use. The first key that the client saves for a contact still comes from our key directory, so if a server swaps a key in before your first contact with someone, the client doesn't detect it. The fix protects every contact whose key the client has already saved, because from then on a key that the server swaps in no longer shows as verified. We don't have a way yet for you to compare a contact's key with them outside of Aster.

## Credit

Reported by @NotAFlightRisk.
