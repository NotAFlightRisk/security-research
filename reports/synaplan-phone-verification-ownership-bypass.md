---
title: Phone verification confirm step skips the ownership check
summary: Any signed-in user can verify someone else's phone number on their own account, and then they get that person's WhatsApp messages to the service.
ghsa: GHSA-wqjm-ghfp-p68x
repo: metadist/synaplan
severity: medium
cwes: [CWE-287]
ecosystem: self-hosted
packages:
  - { name: metadist/synaplan, affected: '<= 5.10.1', patched: 5.10.2 }
fixes:
  - https://github.com/metadist/synaplan/commit/305f75b7a8b037e5e9257d43a10daae1f9cb3081
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: cristiangrxs, role: remediation_developer }
timeline:
  - { date: 2026-11-12, event: reported }
  - { date: 2026-11-24, event: triaged }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-25, event: released, note: 5.10.2 }
  - { date: 2026-11-25, event: published }
links:
  - { label: 5.10.2 release notes, url: 'https://github.com/metadist/synaplan/releases/tag/v5.10.2' }
---

## Summary

An authenticated user can mark any phone number as verified on their own account without controlling it, by calling `POST /api/v1/user/verify-phone/request` and then `POST /api/v1/user/verify-phone/confirm`. `request` (`backend/src/Controller/PhoneVerificationController.php`, `requestVerification`) returns the generated code in its own JSON response, and `confirm` (`confirmVerification`) only compares a submitted code against the code stored on the caller's own record, with no evidence that the caller controls the number. Because inbound WhatsApp messages are attributed to the most recently verified owner of a number, this lets one user take over another user's inbound WhatsApp conversations.

## Details

The intended ownership proof lives in the WhatsApp path. `WhatsAppIntake::handleVerificationCode` (`backend/src/Service/WhatsApp/Turn/WhatsAppIntake.php`) normalises the sender's number and the number stored in the pending verification and requires them to match (`if ($expectedPhone !== $fromPhoneFormatted)`) before marking the number verified. So verifying through WhatsApp means the code arrived in a message sent from the number being claimed.

The HTTP `confirm` route skips that. `requestVerification` stores `phone_verification = {phone_number, code, ...}` on the caller and returns the code to the caller in the response (`issuedCodeResponse`). `confirmVerification` then reads that stored record, checks the submitted code equals the stored code, and on a match sets `phone_number` and `phone_verified_at` on the caller, with no check that the caller controls the number. The code the caller must submit is the same code the previous call just handed them.

Attribution of inbound messages makes this cross-user. `EmailChatService::findOrCreateUserFromPhone` resolves an inbound WhatsApp sender to a user by exact `phone_number` ordered `phone_verified_at DESC LIMIT 1`, so the most recently verified owner wins. There is no uniqueness check, so two accounts can hold the same verified number and the newer verification takes over. Codex, given the code with no conclusion, traced the same chain and the same `DESC LIMIT 1` tie-break.

## Proof of concept

As any logged-in user A (registration is open by default), with WhatsApp enabled (`WhatsAppService::isAvailable`):

1. `POST /api/v1/user/verify-phone/request` with `{"phone_number": "<victim B's number>"}`. The response body contains `verification_code`.
2. `POST /api/v1/user/verify-phone/confirm` with `{"code": "<that code>"}`. A's account now has B's number with a fresh `phone_verified_at`, newer than B's own.

From then on, a WhatsApp message B sends to the service is resolved to A, so A receives B's inbound messages and the assistant answers them in A's context. A can repeat step 1-2 to stay the newest verification.

## Impact

Any authenticated user verifies a phone number they do not own, and hijacks the inbound WhatsApp routing for that number: they read another user's incoming WhatsApp messages and media, and those messages are handled under the attacker's account. It needs WhatsApp enabled and the victim to use the WhatsApp channel. The WhatsApp verification path is unaffected; the gap is the `confirm` HTTP route accepting a self-served code.
