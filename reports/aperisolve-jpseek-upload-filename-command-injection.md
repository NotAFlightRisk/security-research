---
title: Unauthenticated RCE via upload filename in JPSeek analyzer
summary: A crafted filename on one anonymous image upload breaks out of the JPSeek script's quoting and runs commands as root in the worker container.
ghsa: GHSA-m5f8-qc9j-mc55
repo: Zeecka/AperiSolve
severity: critical
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
score: 9.8
cwes: [CWE-78]
ecosystem: self-hosted
packages:
  - { name: Zeecka/AperiSolve, affected: '>= 3.2.1, <= 3.7.14', patched: 3.7.15 }
fixes:
  - https://github.com/Zeecka/AperiSolve/commit/bc65e0491e61899f8a4a2a74dee1dc2bacc4bf2f
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Zeecka, role: coordinator }
timeline:
  - { date: 2026-11-07, event: reported }
  - { date: 2026-11-09, event: triaged }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-11-09, event: released, note: 3.7.15 }
  - { date: 2026-11-22, event: published }
links:
  - { label: 3.7.15 release notes, url: 'https://github.com/Zeecka/AperiSolve/releases/tag/3.7.15' }
  - { label: 'The earlier JPSeek password advisory (GHSA-8r22-62p7-9jrp)', url: 'https://github.com/Zeecka/AperiSolve/security/advisories/GHSA-8r22-62p7-9jrp' }
---

## Summary

AperiSolve runs each uploaded image through steganography tools in a worker process. The JPSeek analyzer wraps the image path in Tcl braces `{...}` inside an `expect` script to quote it, but that path comes from the uploaded filename, which is stored without sanitising, so a filename containing `}` breaks out of the braces and the rest is evaluated as Tcl. A single unauthenticated `POST /upload` with a crafted filename then runs an arbitrary command as the worker's user. This is the filename half of GHSA-8r22-62p7-9jrp, whose fix moved the password into an environment variable but left the filename interpolated into the same braces.

## Proof of concept

Upload a real JPEG (so content detection selects JPSeek) with this multipart filename - one dot, so the whole payload becomes the stored extension:

`a.jpg}; exec sh -c {id>p}; #`

The extension is stored verbatim, so `self.img` becomes `../<md5>.jpg}; exec sh -c {id>p}; #`, which `build_cmd` interpolates into the one-line Tcl script:

`spawn jpseek {../<md5>.jpg}; exec sh -c {id>p}; #} {.../jpseek.out}; expect "Passphrase:"; ...`

Tcl runs `spawn jpseek ../<md5>.jpg`, then the injected `exec sh -c {id>p}` (writing `id` output to a file `p`), then treats `#...` as a comment. No password and no authentication are needed: JPSeek runs on any JPEG under the default analysis, with or without a password.

Verified on the published image: one upload creates `p` containing `uid=0(root)` in the worker container.

## Impact

Arbitrary command execution as root in the worker container, reachable by any unauthenticated visitor. The worker shares the results volume and the Postgres/Redis network, so this discloses stored uploads and submitted passwords. The stored path is capped at 128 characters, so the command gets about 38 - enough for a shell one-liner or to fetch a larger payload.
