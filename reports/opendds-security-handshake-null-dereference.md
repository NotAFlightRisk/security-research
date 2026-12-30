---
title: Handshake request with an unsupported key agreement algorithm crashes a DDS Security participant
summary: One handshake message naming a key exchange OpenDDS doesn't know crashes any participant with DDS Security on. It happens before the sender has proved who they are.
ghsa: GHSA-vw34-7c47-5ph8
repo: OpenDDS/OpenDDS
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
score: 7.5
cwes: [CWE-476]
ecosystem: cpp
packages:
  - { name: OpenDDS, affected: '>= 3.13, <= 3.34.0', patched: 3.35.0 }
fixes:
  - https://github.com/OpenDDS/OpenDDS/commit/fb6dcebdf4abb3503d35d597ec26281055bdfdcc
credits:
  - { login: LinZheX, role: reporter }
  - { login: fj-blanco, role: finder }
  - { login: NotAFlightRisk, role: finder }
  - { login: simpsont-oci, role: remediation_developer }
  - { login: simpsont-oci, role: coordinator }
timeline:
  - { date: 2026-12-26, event: reported, note: by us as GHSA-534r-wgw6-4858 }
  - { date: 2026-12-30, event: patched }
  - { date: 2026-12-30, event: released, note: 3.35.0 }
  - { date: 2026-12-30, event: published }
links:
  - { label: 3.35.0 release notes, url: 'https://github.com/OpenDDS/OpenDDS/releases/tag/v3.35.0' }
---

## Summary

The built-in authentication plugin in OpenDDS's DDS Security support did not check the key agreement algorithm (`c.kagree_algo`) named in an incoming authentication handshake request. If the algorithm was missing or not one that OpenDDS supports, the participant dereferenced a null pointer while preparing its reply and crashed.

## Impact

The request is processed before the remote participant has proven that it holds the private key for its certificate. An attacker who can send RTPS messages to a participant with DDS Security enabled, and who has a copy of any identity certificate issued by the domain's identity CA, can crash that participant.

Only participants with DDS Security enabled are affected.

## Our report

An OpenDDS participant with DDS Security enabled crashes with a segmentation fault when it receives an authentication handshake request whose `c.kagree_algo` property is absent or names an unsupported key-agreement algorithm. The replier dereferences a null pointer in `AuthenticationBuiltInImpl::begin_handshake_reply`, so any peer whose identity certificate is signed by the configured Identity CA can remotely terminate a participant process.

`begin_handshake_reply` reads the remote-supplied `c.kagree_algo` binary property and passes it straight to `SSL::DiffieHellman::factory` (`dds/DCPS/security/SSL/DiffieHellman.cpp:709`). The factory returns a null pointer for any value other than the two recognised strings `DH+MODP-2048-256` and `ECDH+prime256v1-CEUM`, which includes an absent or empty property. The result is never checked: the next statement builds `CredentialHash(*remote_cert, *diffie_hellman, cpdata, cperm)` and immediately invokes it, so `CredentialHash::operator()` dereferences the null `DiffieHellman` reference at `dh_.kagree_algo()` (`dds/DCPS/security/Authentication/LocalAuthCredentialData.cpp:54`). The same null pointer is read again when the reply token is assembled (`diffie_hellman->kagree_algo()` and `diffie_hellman->pub_key()`).

This is a defect in the built-in DDS Security authentication plugin and is reachable only when DDS Security is enabled, so it is not a plain-RTPS or specification-inherent issue; the DDS Security specification does not require aborting the process on an unsupported key-agreement algorithm, and a conforming implementation returns a validation failure instead. Because the crash precedes the permissions check, the access-control layer cannot mitigate it.

## Our proof of concept

In a DDS Security deployment, a participant whose identity certificate chains to the shared Identity CA initiates a handshake with a target participant, which processes the `HandshakeRequestMessageToken` in `begin_handshake_reply`. Every binary property is well-formed (`c.id` is a valid CA-signed certificate, `c.pdata` carries a matching participant GUID) except `c.kagree_algo`, which is set to any unsupported value, for example an empty octet sequence or `bogus`. Certificate validation and the GUID check pass, control reaches `SSL::DiffieHellman::factory`, and it returns null. The target crashes with SIGSEGV before access control is evaluated.

## Patches

Fixed in OpenDDS 3.35.0. A handshake request whose key agreement algorithm is missing or unsupported is now rejected with a security error.

There's no workaround for older versions.
