---
title: gmsm block-cipher decryption panics on malformed IV or ciphertext
summary: An encrypted key or CMS message with an IV or ciphertext of the wrong length makes gmsm's decryption panic, so anyone who can send you one can crash the service.
ghsa: GHSA-697g-g6mq-w29r
repo: emmansun/gmsm
severity: medium
cwes: [CWE-20, CWE-248]
kind: crash
ecosystem: go
packages:
  - { name: github.com/emmansun/gmsm, affected: '<= 0.45.0', patched: 0.45.1 }
fixes:
  - https://github.com/emmansun/gmsm/commit/284d6cea8ad2aa2a2b98d135d3c2e42d3d1055ef
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: emmansun, role: coordinator }
  - { login: emmansun, role: remediation_developer }
timeline:
  - { date: 2026-10-13, event: reported }
  - { date: 2026-10-14, event: triaged }
  - { date: 2026-10-14, event: patched }
  - { date: 2026-10-14, event: published }
  - { date: 2026-10-23, event: released, note: 0.45.1 }
links:
  - { label: 0.45.1 release notes, url: 'https://github.com/emmansun/gmsm/releases/tag/v0.45.1' }
---

## Summary

gmsm's PBES and CMS decryption passes attacker-controlled cipher parameters to Go's standard CBC and ECB modes without checking their length first. A structurally valid DER blob whose CBC IV isn't one block long, or whose ciphertext isn't a whole number of blocks, makes the decrypt call panic, and nothing in the `pkcs`, `pkcs8`, `pkcs7` or `cfca` packages recovers it. So a remote sender can crash any service that decrypts untrusted key or message material with gmsm.

## Proof of concept

Run against gmsm v0.45.0. The sink is `cbcDecrypt` in `pkcs/cipher.go`, which reads the IV from the encryption parameters and hands it to `cipher.NewCBCDecrypter`. A real encrypted PKCS#8 key is built with the library's own defaults, then its 16-byte CBC IV is swapped for a 1-byte IV and the key is parsed again.

```go
pw := []byte("password")
key, _ := sm2.GenerateKey(rand.Reader)
der, _ := pkcs8.MarshalPrivateKey(key, pw, nil) // default PBES2 / AES-256-CBC
pkcs8.ParsePKCS8PrivateKey(der, pw)             // fine

var epki struct {
	Algo      pkix.AlgorithmIdentifier
	Encrypted []byte
}
asn1.Unmarshal(der, &epki)
var p2 struct{ KDF, Scheme pkix.AlgorithmIdentifier }
asn1.Unmarshal(epki.Algo.Parameters.FullBytes, &p2)
badIV, _ := asn1.Marshal([]byte{0x00}) // 1-byte IV, not a 16-byte block
p2.Scheme.Parameters = asn1.RawValue{FullBytes: badIV}
np, _ := asn1.Marshal(p2)
epki.Algo.Parameters = asn1.RawValue{FullBytes: np}
bad, _ := asn1.Marshal(epki)

pkcs8.ParsePKCS8PrivateKey(bad, pw) // panic: cipher.NewCBCDecrypter: IV length must equal block size
```

## Impact

The sink is reached through several documented entry points, all before or independent of any password or key check. `pkcs8.ParsePKCS8PrivateKey` reaches it for any PBES2 CBC or ECB scheme; `pkcs7.(*PKCS7).Decrypt` and `DecryptUsingPSK` reach it from the content-encryption parameters of a CMS message; `cfca.ParseSM2` reaches the ciphertext case via `DecryptBySM4CBC`. The clearest case is CMS: decrypting messages from other parties is what `pkcs7` is for, and an attacker who holds the recipient's public certificate can craft, or just tamper with, an envelope whose IV or ciphertext is the wrong length and crash the recipient as it decrypts. It's availability only, no memory disclosure or key leak, but it's the same uncaught-panic-on-malformed-input class you've already published advisories for. A `len(iv) == block size` and `len(ciphertext) % block size == 0` check at each site closes every path here.
