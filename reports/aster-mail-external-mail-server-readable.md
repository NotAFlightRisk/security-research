---
title: External mail is readable by the Aster server
summary: Anyone with access to Aster's server could read the subject, body and attachments of mail sent to outside addresses, because the client handed over the key with it.
ghsa: GHSA-qx33-j37v-vch7
repo: Aster-Privacy/Aster-Mail
severity: medium
cwes: [CWE-311]
ecosystem: apps
packages:
  - { name: Aster-Privacy/Aster-Mail, affected: '< 1.4.80', patched: 1.4.80 }
fixes:
  - https://github.com/Aster-Privacy/Aster-Mail/pull/851
  - https://github.com/Aster-Privacy/Aster-Mail/pull/891
  - https://github.com/Aster-Privacy/Aster-Mail/commit/014f93669c0963fb404bbb61e902226b05986d8a
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: findleyl, role: remediation_developer }
timeline:
  - { date: 2026-10-23, event: reported }
  - { date: 2026-10-23, event: triaged }
  - { date: 2026-10-24, event: patched }
  - { date: 2026-11-05, event: released, note: 1.4.80 }
  - { date: 2026-11-11, event: published }
links:
  - { label: 1.4.80 release notes, url: 'https://github.com/Aster-Privacy/Aster-Mail/releases/tag/v1.4.80' }
---

## Summary

Aster Mail's README and security policy say every message is encrypted locally and the server can never read your mail, with external mail protected by OpenPGP. When you send to an external address the client encrypts the subject, body and recipients with a throwaway AES-GCM key and then hands that key to the server next to the ciphertext, while attachments go as plain base64. It never does the OpenPGP encryption itself, even with the recipient's key already in hand and "require encryption" on, so the server can read the whole message.

## Proof of concept

`encrypt_with_ephemeral_key` (send_queue_ephemeral.ts) makes an AES-GCM key, encrypts the recipients, subject and body under it, then exports the raw key and returns it as `ephemeral_key`.

`execute_external_send` (send_queue_execute.ts) always puts that `ephemeral_key` into the server request beside `encrypted_subject` and `encrypted_body`, with `acknowledge_server_readable` defaulting to true, and no caller ever sets it false or asks the user.

Attachments go through `prepare_external_attachments`, which only base64-encodes the raw bytes, and when a signature is added `signed_mime` carries the whole plaintext MIME as base64.

The one client-side OpenPGP step is a detached signature (build_signed_mime_payload): it signs, it doesn't encrypt. `encrypt_for_recipients` encrypts only for internal recipients and leaves the external body untouched. Scheduled external mail takes the same route (scheduled.ts, `server_readable_content`).

## Impact

Anyone with access to the server - the operator, a breach, or a legal demand - can read the subject, body and attachments of all external mail, including mail sent with encryption required. That is the opposite of the documented promise that content is encrypted locally and unreadable by the server.

## Caveat

The password-protected "secure message" mode (`secure_external`) encrypts locally with a separate password and isn't affected.

## Fix

When every outside recipient has a usable OpenPGP key and the message is set to be encrypted, the client now builds the OpenPGP message itself, one copy per recipient, with the body and the attachments inside it. The server receives those encrypted copies and relays them. The request still carries a transport key, but it now covers only the recipient list, the outer subject and an empty placeholder body. The server needs the recipient list to deliver the mail.

When encryption is required, or you turned the padlock on for a recipient, and the encrypted copy cannot be built, the send stops with an error and nothing leaves the device. The attachment size limit described in the next section is the one exception.

The README and SECURITY.md now describe outside mail as it works.

## What the server can still read

- Mail to an outside recipient who has no usable OpenPGP key. This is how mail to any address without a key works. The recipient shows **Protected in Transit** in the compose window instead of **End-to-End Encrypted** when encryption indicators are on.
- The subject line of an encrypted message sent from the web or desktop app, unless **Hide subject on encrypted mail** is on in **Settings > Encryption**. The setting is off by default, because OpenPGP mail normally carries the subject outside the encrypted part. When it is on, the server receives no subject, the message leaves with three dots in its place, and the real subject travels inside the encrypted part. The Android app always sends the subject inside the encrypted part.
- Scheduled mail and expiring mail to outside addresses. They can't use OpenPGP yet. If the padlock is on for an outside recipient, the app refuses to schedule the message or set it to expire, and it tells you why. It also refuses to schedule to an outside address while required encryption is on. In every other case the message is sent readable by the server.
- A message whose attachments total more than 11 MB. If the padlock is on for an outside recipient, the send stops with an error. Otherwise the message is sent readable by the server, including when required encryption is on.
- Sender and recipient addresses and timestamps, which mail delivery needs.

The server looks up outside recipients' public keys (WKD and keyservers) and hands them to the client. To be certain that a key belongs to your recipient, compare its fingerprint with them directly.

## Fixed versions

The fix is on the server and in the web app. Update the desktop app to 1.4.80 or later and the Android app to 1.0.22 or later. The iOS app gets it in its next App Store release.
