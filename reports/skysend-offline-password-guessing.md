---
title: Offline password guessing on password-protected files
summary: Anyone with a share link can guess a protected file's password offline, past the rate limit and lockout, so a short password or PIN doesn't keep the file safe.
ghsa: GHSA-rxxj-c5wr-phqp
repo: Skyfay/SkySend
severity: medium
cwes: [CWE-307, CWE-521]
ecosystem: self-hosted
packages:
  - { name: SkySend, affected: '<= 2.12.2', patched: 3.0.0 }
fixes:
  - https://github.com/Skyfay/SkySend/commit/1399eb007642b0cd844f89baaaabf14646ccd6af
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Skyfay, role: coordinator }
  - { login: Skyfay, role: remediation_developer }
timeline:
  - { date: 2026-10-08, event: reported }
  - { date: 2026-10-08, event: patched }
  - { date: 2026-10-08, event: released, note: 3.0.0 }
  - { date: 2026-10-08, event: published }
links:
  - { label: 3.0.0 release notes, url: 'https://github.com/Skyfay/SkySend/releases/tag/v3.0.0' }
---

## Summary

A password-protected file's password can be guessed offline by anyone who holds the share link, because the unauthenticated `GET /api/info/:id` returns the file's encrypted metadata and nonce alongside both salts. That is everything needed to test a guess locally against the AES-GCM tag, so the server's rate limit and `PASSWORD_MAX_ATTEMPTS` lockout never come into play. The threat model says password protection keeps a leaked link safe - for short passwords it doesn't.

## Proof of concept

Stood up `skyfay/skysend:latest` (2.12.2) and uploaded a file with the CLI under PIN `1234`. The share link's fragment holds `protectedSecret = secret XOR Argon2id(password)`.

An attacker with the link needs one unauthenticated request:

```
GET /api/info/<id>
-> passwordSalt, salt, passwordAlgo, encryptedMeta, nonce  (no auth)
```

From there, guessing is entirely offline, with the GCM tag as the oracle:

```
for each guess:
  k      = Argon2id(guess, passwordSalt)        # public params
  secret = protectedSecret XOR k                # fragment XOR k
  metaKey= HKDF(secret, salt, "skysend-metadata")
  ok     = AES-GCM.decrypt(encryptedMeta, nonce, metaKey)  # tag verifies -> correct
```

With the server stopped, this correctly rejected `0000` and `9999` on the GCM tag and accepted `1234`, decrypting the file's real metadata (`{"name":"secret.txt","size":34,...}`) - no server contact after the single info fetch. Each guess costs one Argon2id run, about 0.4s single-threaded here, so a four-digit PIN is at most a few thousand seconds and trivially parallelised.

Two things widen this. There is no minimum password length, so a PIN is accepted at all. And online guessing is not closed either: `GET /api/download/:id` authenticates via `authMiddleware`, which never records failures, so a guesser can skip `/api/password/:id` (which does have the lockout) and submit tokens straight to the download endpoint.

## Impact

Anyone who obtains a share link - the case password protection is meant to cover, like a link rewritten by a mail security gateway (see the threat model) - can brute-force a weak password offline and decrypt the file, with no rate limit or lockout in the way. The notes path already avoids this: it returns the ciphertext only after the token-checked, lockout-guarded view endpoint. Doing the same for files (release `encryptedMeta` only after the token is verified, add the lockout to `authMiddleware`, set a minimum password length) closes it.
