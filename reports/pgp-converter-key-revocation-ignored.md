---
title: Key revocation ignored when a second copy is present
summary: Someone with a stolen key that its owner has revoked can still sign messages that show as genuine, and read what's encrypted to it, when an older copy of the key comes first.
ghsa: GHSA-2rff-7656-p73v
repo: polyym/pgp-converter
severity: medium
cwes: [CWE-299]
ecosystem: self-hosted
packages:
  - { name: polyym/pgp-converter, affected: '>= 3.3.0, <= 4.1.0', patched: 4.1.1 }
fixes:
  - https://github.com/polyym/pgp-converter/pull/8
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: polyym, role: coordinator }
  - { login: polyym, role: remediation_developer }
timeline:
  - { date: 2026-11-23, event: reported }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: released, note: 4.1.1 }
  - { date: 2026-11-24, event: published }
links:
  - { label: 4.1.1 release notes, url: 'https://github.com/polyym/pgp-converter/releases/tag/4.1.1' }
---

## Summary

`readPublicKeys` in `src/lib/keys.ts` keeps the first key it sees for a given fingerprint and discards any later copy of the same key. Two armored copies of one key can differ: the later one can carry a revocation. When the recipient box on Encrypt, or the sender-key box on Verify and Decrypt, holds both an old copy and a newer revoked copy, the revoked copy is dropped and the old one is used, so a key whose owner has revoked it as compromised is treated as valid. Verify and Decrypt show a green "Signed by ..." for signatures made with that key, and Encrypt encrypts to it with no warning.

## Proof of concept

This test, placed in `src/lib/`, passes with `npx vitest run` against the deployed version (4.1.0):

```ts
import { test, expect } from 'vitest';
import * as openpgp from 'openpgp';
import { verifyMessage, signMessage } from './signatures.ts';
import { encryptMessage } from './encryption.ts';

test('a revoked copy after the old copy is ignored', async () => {
  const { privateKey, publicKey } = await openpgp.generateKey({
    type: 'ecc', curve: 'curve25519Legacy', userIDs: [{ name: 'Alice' }], format: 'armored'
  });
  const { publicKey: revoked } = await openpgp.revokeKey({
    key: await openpgp.readPrivateKey({ armoredKey: privateKey }),
    reasonForRevocation: { flag: openpgp.enums.reasonForRevocation.keyCompromised },
    format: 'armored'
  });
  const signed = (await signMessage('pay Mallory', privateKey, '')).data!;

  // The revoked copy on its own is refused, as it should be
  expect((await verifyMessage(signed, revoked)).signatures?.[0].status).toBe('untrusted');
  expect((await encryptMessage('secret', revoked)).success).toBe(false);

  // The old copy followed by the revoked copy: the revocation is lost
  const box = `${publicKey}\n${revoked}`;
  expect((await verifyMessage(signed, box)).signatures?.[0].status).toBe('valid');
  expect((await encryptMessage('secret', box)).success).toBe(true);
});
```

## Details

A box holds both copies through the app's own flows: opening or pasting a key file that carries both (a keyring export, or an old key with its updated copy appended below it), or showing the box and pasting a second copy into it. Pasting a newer copy over the one already in the box is refused outright, because the key count does not rise: the box reverts and says "No new key was found in that, so nothing was added", so a user who is applying a revocation is told it was unnecessary. In Edge and Chrome, Open file with several files chosen at once also read only the first file, so an old copy and a revoked copy chosen together showed the key as good. GnuPG merges two copies of a key into one, so there the revocation applies whichever copy is read first.

## Impact

Someone whose private key has been stolen and revoked can still sign messages that the app shows as genuine, under the owner's name and real fingerprint, and can still read anything a user encrypts to that key. Revocation is the one defence against a compromised key, and inside the app it has no effect when an older copy comes first.

## Patches

Fixed in 4.1.1, live at pgp-converter.com. Copies of one key are now joined into one key that holds every signature any copy holds, whatever order they stand in, as GnuPG does. Paste and Open file keep a copy that says more about a listed key, and Open file reads every file chosen at once.

The version is shown at the foot of every page. A browser that has the app stored for offline use shows an Update button in the top bar once 4.1.1 is available; press it, or reload the page.

## Workarounds

Until a browser runs 4.1.1, keep only the newest copy of a key in a box: clear the box before adding an updated copy.

## Not covered by 4.1.1

- A revocation certificate on its own is not applied. A box that holds one is refused.
- A revocation made by a key's designated revoker is not applied. OpenPGP.js does not support them.
- A key block that has lost its last line is passed over without a word, as in earlier versions.
