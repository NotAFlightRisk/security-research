---
title: 'Opening a key bundle can silently replace a contact''s key'
summary: Open a crafted key bundle in PGP Tools and it quietly swaps a contact's key for the attacker's, so messages you encrypt to that person can only be read by the attacker.
ghsa: GHSA-jhf2-qx62-92vh
repo: Am-I-Being-Pwned/PGP-Tools
severity: high
cvss: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
score: 7.4
cwes: [CWE-357, CWE-451]
ecosystem: apps
packages:
  - { name: PGP Tools, affected: '>= 1.5.0, <= 2.0.0', patched: 2.0.1 }
fixes:
  - https://github.com/Am-I-Being-Pwned/PGP-Tools/commit/2d8afc604af789652228a998e020eccd6b91d927
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Acorn221, role: remediation_developer }
timeline:
  - { date: 2026-10-26, event: reported }
  - { date: 2026-10-27, event: patched }
  - { date: 2026-10-28, event: released, note: 2.0.1 }
  - { date: 2026-10-28, event: published }
---

## Summary

When PGP Tools is given text that contains two or more public keys, it imports all of them straight away. There's no preview and nothing to confirm. If one of those keys has the same fingerprint as an existing contact, the incoming copy overwrites the stored one.

An attacker can use this to swap out the key you encrypt to for someone you already have, and to add a second contact with that person's name.

## Details

The attacker builds one key block that holds two keys:
1. The target contact's real public key with its encryption subkey removed. Anyone can do this to a public key, and the stripped copy is still valid and keeps the same fingerprint.
2. A new key whose user ID copies the contact's name and email.

They hide the block in a web page, for example off-screen inside a forum post. The user selects the post and chooses "Open in PGP Tools". Any selection containing a public key block goes to the import flow, and the import flow takes both keys at once. The only feedback is two brief toasts, "Added 1 contact" and "1 contact updated".

The result:
- The real contact now holds the stripped copy. It can no longer be encrypted to, so the recipient picker stops offering it. Its card in the contacts list looks unchanged.
- The attacker's key sits next to it under the same name and email.
- Searching for that person in the recipient picker returns one match, and it's the attacker's key. The picker shows no key IDs, so it looks like the right person. Only the generated avatar is different.

## Proof of concept

1. In PGP Tools, add a contact by pasting their public key. Save the same key as `contact.asc`.
2. Build the bundle with gpg:

   ```sh
   # The contact's key, minus its encryption subkey
   export GNUPGHOME=$(mktemp -d)
   gpg --import contact.asc
   gpg --export --export-filter drop-subkey='usage =~ e' > stripped.gpg

   # A new key with the contact's name and email
   export GNUPGHOME=$(mktemp -d)
   gpg --batch --passphrase '' --quick-gen-key "Their Name <their@email>" default default never
   gpg --export > lookalike.gpg

   # Both keys in one armored block
   export GNUPGHOME=$(mktemp -d)
   gpg --import stripped.gpg lookalike.gpg
   gpg --armor --export > bundle.asc
   ```

3. Drop `bundle.asc` onto the contacts list. To test the right-click route, put the block inside a web page instead, select it, and choose "Open in PGP Tools".
4. Open the original contact's details, which now say it can't be encrypted to. Then start an encryption and search for the contact under Recipients.

Conditions:
- The user opens attacker-supplied text with "Open in PGP Tools", or pastes or drops it into an import screen. The key block can hide inside text that looks harmless.
- PGP Tools is unlocked when the import runs.
- The overwrite only affects contacts added by hand, by pasting, dropping or picking a file. Going by the code, contacts fetched from GitHub or keys.openpgp.org aren't overwritten. The lookalike contact is still added next to them, though, and the picker gives no key ID to tell the two apart.

## Impact

Every message the user encrypts to that contact from then on is encrypted only to the attacker's key. The real recipient can't open it. The attacker can read it as soon as they get a copy, and getting copies of messages is exactly what encryption is supposed to make harmless.

Because the attacker's contact carries the real person's name, anything the attacker signs would also show as verified from that name. The verify card does print the key ID, which won't match the real one.

The swap does leave traces. Two contacts with the same name appear in the list, and the real recipient may report that they can't open messages. But the user is never asked to approve the change, and nothing warns them when they choose the recipient.
