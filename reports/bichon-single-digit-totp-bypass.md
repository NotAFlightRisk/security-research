---
title: TOTP verification trusts client code length, bypassing 2FA
summary: Bichon only checked as many digits of a two-factor code as you sent it, so someone with your password could get in by guessing a single digit. There are only ten of those to try, not a million.
ghsa: GHSA-5vpq-7fw5-h2rj
repo: rustmailer/bichon
severity: medium
cwes: [CWE-287]
ecosystem: self-hosted
packages:
  - { name: rustmailer/bichon, affected: '<= 2.4.10', patched: 2.5.0 }
fixes:
  - https://github.com/rustmailer/bichon/commit/1ee6e6b4c7f7ffc13c5a9b8f2cc2048a9b1ece6b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: boy00720, role: reporter }
  - { login: rustmailer, role: remediation_developer }
  - { login: rustmailer, role: coordinator }
timeline:
  - { date: 2026-11-19, event: reported }
  - { date: 2026-12-28, event: triaged }
  - { date: 2026-12-28, event: patched }
  - { date: 2026-12-30, event: released, note: 2.5.0 }
  - { date: 2026-12-30, event: published }
links:
  - { label: 2.5.0 release notes, url: 'https://github.com/rustmailer/bichon/releases/tag/2.5.0' }
---

## Summary

The TOTP verification step at `POST /api/auth/mfa/verify` derives the number of expected digits from the length of the code the client submits, so a one-character code is checked against a one-digit TOTP. That collapses the second factor's keyspace from one-in-a-million to one-in-ten, and the login challenge is not consumed by a failed attempt, so an attacker who already has a user's password can defeat TOTP in a handful of requests and obtain a full session. Against an admin that is a full account takeover.

## Proof of concept

Stood up from the project's own Docker image (`rustmailer/bichon:latest`, 2.4.3) on loopback, with TOTP enabled on the `admin` account the ordinary way. An attacker who knows only the password then:

```
POST /api/login            {"username":"admin","password":"admin@bichon"}
    -> 200 {"mfa_required": true, "mfa_challenge": "<id>", "access_token": null}

for d in "0".."9":
    POST /api/auth/mfa/verify  {"challenge":"<id>","code": d}
    -> code "4": 200 {"success": true, "access_token": "<webui token>"}

POST uses that token on /api/v1/mfa/status -> 200  (the session is real and admin)
```

A single digit succeeded. The same `mfa_challenge` is reused across every guess because it is only deleted on success.

## Details

`mfa_verify` (`crates/server/src/rest/public/mfa.rs`) validates the challenge, then calls `user.verify_totp_code(&code, 1)`. That reaches `totp::verify_code(secret, code, window)` (`crates/core/src/utils/totp.rs:119`), which for each of the three time steps calls `totp_code_at(secret, ts, code.len() as u32)` at line 128 and compares the result to the submitted code. `totp_code_at` (line 91) computes `binary % 10u32.pow(digits)` with `digits = code.len()`, so a one-character submission yields a one-digit expected code and the comparison lengths match at line 131. Each guess therefore matches whenever any of the three windows ends in that digit, about a 27% chance; trying `0`..`8` leaves only the all-nines case.

`authenticate_user` (`crates/core/src/users/mod.rs:464`) issues the `mfa_challenge` only after the password verifies, and it lives for five minutes (`new_mfa_challenge`, `crates/core/src/token/mod.rs:158`). A failed `mfa_verify` returns before the `delete_impl` on line 105, so the challenge survives repeated guesses. The login rate limiter is 10 per IP per 600s with a burst of 10, which is more than the login plus nine guesses the attack needs.

## Impact

Any account with TOTP enabled can be taken over by someone who has its password alone, which is the exact situation the second factor exists to stop. The verify endpoint is unauthenticated and on by default, and TOTP has behaved this way since it was introduced in 2.1.0.


## Patches

Fixed in 2.5.0. Only a full six-digit code counts now, everywhere Bichon asks for one: logging in, setting two-factor up, turning it off and enrolling again. A wrong guess still doesn't use up the login challenge, but there are a million codes to get through rather than ten.
