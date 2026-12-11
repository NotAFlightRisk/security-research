---
title: 'Message::verify accepts non-document signature types'
summary: rpgp's Message::verify accepts any type of signature, so a certification lifted from someone's public key can be passed off as a message they signed.
ghsa: GHSA-h834-358q-rx97
repo: rpgp/rpgp
severity: medium
cwes: [CWE-347]
ecosystem: crates-io
packages:
  - { name: pgp, affected: '<= 0.21.0', patched: '>=0.21.1' }
fixes:
  - https://github.com/rpgp/rpgp/pull/868
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: hko-s, role: remediation_developer }
  - { login: dignifiedquire, role: remediation_reviewer }
timeline:
  - { date: 2026-10-05, event: reported }
  - { date: 2026-11-04, event: patched }
  - { date: 2026-11-10, event: triaged }
  - { date: 2026-11-11, event: released, note: 0.21.1 }
  - { date: 2026-11-11, event: published }
links:
  - { label: 0.21.1 release notes, url: 'https://github.com/rpgp/rpgp/releases/tag/v0.21.1' }
---

## Summary

`Message::verify` (and `verify_read` / `verify_nested` / `verify_nested_explicit`) accept a signature of any type as a valid signature over an OpenPGP message. RFC 9580 restricts data/message signatures to type Binary (0x00) and Text (0x01); a certification (0x10 to 0x13), key or subkey binding (0x18/0x19), direct-key, revocation, standalone or timestamp signature must not be treated as a message signature. rpgp accepts all of them.

Because certifications and bindings are public, they ship in every copy of a certificate, an attacker with no private key can lift one and reassemble it into a "signed message" that `Message::verify` reports as validly signed by the key's owner. This is signature type confusion (CWE-347).

## Proof of concept

Against the published `pgp` 0.21.0 (latest) and 0.20.0 from crates.io, using only a public certificate. The user-id self-certification (type CertPositive, 0x13) is reconstructed into the bytes it signed, wrapped as a message, and verified:

```rust
let user = &spk.details.users[0];
let cert_sig = &user.signatures[0];        // type CertPositive (0x13), public
// rebuild the bytes the certification signed (0x99 || key body, 0xB4 || uid body),
// then forge: [cert_sig Signature packet][Literal Data = those bytes]
let mut msg = Message::from_bytes(&forged[..]).unwrap();
let sig = msg.verify_read(&spk).unwrap();  // Ok; sig.typ() == Some(CertPositive)
```

`verify_read` returns `Ok` and the accepted signature's type is `CertPositive`, not Binary or Text.

## Why it happens

The message-verify path (`src/composed/message/types.rs`, the `Signed` arm) checks the two-octet hash prefix and calls `key.verify(...)`, but never reads `config.typ`. The signature's `typ` is consulted only in `reader/signed_many.rs` to choose text/binary normalization, never to gate acceptance. So a signature whose signed data equals the attacker-supplied literal body verifies regardless of its type.

## Impact

Any consumer treating `Message::verify` returning `Ok` as "this key signed this message" can be made to accept a message the key owner never signed. The forged content is not free: it must equal the reconstruction of some existing signature's signed data (for a certification, the key and user-id bytes), so this is signature-context confusion, not arbitrary-message forgery. It still breaks the type separation RFC 9580 requires and turns public certification and binding signatures into accepted message signatures.
