---
title: SFTP allowedPaths confinement bypassed by tilde paths
summary: Paths that start with ~ get past the list of allowed SFTP folders, so a client that's meant to stay in one folder can read and write anything the SSH account can.
ghsa: GHSA-fcw4-p77w-vrqq
repo: billchurch/webssh2
severity: medium
cvss: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N
score: 6.8
cwes: [CWE-22]
ecosystem: npm
packages:
  - { name: webssh2-server, affected: '>= 2.6.0, <= 6.2.0', patched: 6.2.1 }
fixes:
  - https://github.com/billchurch/webssh2/commit/53e08cdf132e39f73cbda415d140319bf5a20849
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: billchurch, role: remediation_developer }
  - { login: billchurch, role: coordinator }
timeline:
  - { date: 2026-11-10, event: reported }
  - { date: 2026-12-03, event: triaged }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-03, event: released, note: 6.2.1 }
  - { date: 2026-12-06, event: published }
links:
  - { label: '6.2.1 release notes (npm stops at 4.0.0)', url: 'https://github.com/billchurch/webssh2/releases/tag/webssh2-server-v6.2.1' }
---

## Summary

When SFTP is enabled and `ssh.sftp.allowedPaths` is set to confine clients to a directory, a client can reach files outside that directory. Any `allowedPaths` entry beginning with `~` makes the path validator accept every `~/...` path, and a `~/../` sequence then escapes the home directory entirely. The resolved path is never re-checked, so list, stat, mkdir, delete and upload all act outside the configured confinement.

## Details

`checkAllowedPaths` in `app/services/sftp/path-validator.ts` has a home-directory special case: if any configured allowed path starts with `~`, any requested path starting with `~/` is accepted, whatever its subpath. So `allowedPaths: ['~/uploads']` does not confine to `~/uploads`; the whole home directory is reachable, for example `~/.ssh/id_rsa`.

`normalizePath` keeps the `~/` prefix and normalises only the remainder, and `path.posix.normalize` leaves a leading `..` in place. `checkPathTraversal` rejects only paths that start with `..`, so `~/../../../etc/passwd` passes both checks. `setupOperation` validates this raw path, then `expandTildePath` joins `realpath('.')` with the unchecked remainder and the expanded absolute path is never validated again before reaching the SFTP operation (`app/services/sftp/sftp-service.ts`). The `shell` backend (`app/services/sftp/shell-file-service.ts`, `resolveTildePath`) expands the validated path the same way.

## Proof of concept

Calling the exported validator (`app/services/sftp/path-validator.ts`) with a tilde confinement:

```js
const opts = { allowedPaths: ['~/uploads'], blockedExtensions: [], checkExtension: false }

validatePath('~/.ssh/id_rsa', opts)          // ok: reads the SSH key, outside ~/uploads
validatePath('~/../../../etc/passwd', opts)   // ok: escapes the home directory
validatePath('/etc/passwd', opts)             // rejected: the control works for absolute paths
```

The first two calls return `ok`; an SFTP client then lists, reads or writes those paths as the SSH user.

## Impact

A client with an SFTP session escapes the `allowedPaths` jail and can read (keys, shell history) or write (`~/.ssh/authorized_keys`, `~/.bashrc`) anywhere the SSH account may, bounded only by that account's permissions. This matters most where a shared or fixed-credential account exposes SFTP to web clients who are meant to be confined to one directory.

## Patches

Fixed in 6.2.1. With `ssh.sftp.allowedPaths` set, each requested path is resolved to the absolute path the operation uses (`~` and relative paths against the remote home directory) and must be an allowed directory or inside one.
