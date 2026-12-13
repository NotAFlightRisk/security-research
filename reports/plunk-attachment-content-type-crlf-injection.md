---
title: CRLF injection via attachment contentType in /v1/send
summary: Anyone with a project's secret key can put line breaks in an attachment's content type and add their own headers or MIME parts inside the email they send.
ghsa: GHSA-q2mj-mrj8-xxj4
repo: useplunk/plunk
severity: low
cwes: [CWE-93]
ecosystem: self-hosted
packages:
  - { name: useplunk/plunk, affected: '< 0.19.0', patched: 0.19.0 }
fixes:
  - https://github.com/useplunk/plunk/commit/b7eafdef4f7569ad6bbe7617a9a8dee756fba8c4
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: driaug, role: remediation_developer }
  - { login: driaug, role: coordinator }
timeline:
  - { date: 2026-11-11, event: reported }
  - { date: 2026-11-11, event: triaged }
  - { date: 2026-11-11, event: patched }
  - { date: 2026-12-04, event: released, note: 0.19.0 }
  - { date: 2026-12-11, event: published }
links:
  - { label: 0.19.0 release notes, url: 'https://github.com/useplunk/plunk/releases/tag/v0.19.0' }
---

## Summary

The `/v1/send` endpoint builds a raw MIME message by interpolating each attachment's `contentType` straight into a `Content-Type:` header with no validation, so an authenticated API user can put carriage-return/line-feed sequences in `contentType` and inject their own MIME part headers or smuggle extra parts into the outgoing message. Every sibling attachment field that reaches the same message (`filename`, `contentId`) is guarded against CR/LF; `contentType` is the one that isn't. This is the field the fix for GHSA-2mvm-rg5v-7hfq left behind.

## Details

`ActionSchemas.send` validates the attachment object in `packages/shared/src/schemas/index.ts`. `filename` is `z.string()...regex(/^[^\r\n"]+$/)` and `contentId` is `...regex(/^[^<>\r\n]+$/)`, but `contentType` is only `z.string().min(1).max(255)` with no character restriction. The value is never sanitised afterwards.

`sendRawEmail` in `apps/api/src/services/SESService.ts` then writes it verbatim into the attachment part: `Content-Type: ${attachment.contentType}` at line 215 (inline parts) and line 231 (regular parts). A CR/LF in the value ends the `Content-Type` header early and the rest is parsed as further headers, a blank line, or a new part.

## Proof of concept

Send a message with one attachment whose `contentType` carries a line break (any `sk_` secret key, default config):

```
POST /v1/send
Authorization: Bearer sk_...
Content-Type: application/json

{
  "to": "victim@example.com",
  "subject": "hi",
  "body": "<p>hi</p>",
  "attachments": [
    {
      "filename": "a.txt",
      "content": "aGVsbG8=",
      "contentType": "text/plain\r\nX-Injected: 1\r\nContent-Transfer-Encoding: 7bit"
    }
  ]
}
```

The generated attachment part becomes:

```
Content-Type: text/plain
X-Injected: 1
Content-Transfer-Encoding: 7bit
Content-Transfer-Encoding: base64
...
```

The injected `X-Injected` header and the second `Content-Transfer-Encoding` are attacker-controlled. With 255 characters to work with, the value can also add a blank line and begin a new MIME part.

## Impact

An authenticated API user can inject arbitrary headers into an attachment MIME part and smuggle additional part structure into the message. Unlike GHSA-2mvm-rg5v-7hfq this sits inside the body of the message, after the top-level headers, so it cannot reach `From`, `To`, `Subject` or `Bcc` and cannot spoof the envelope. The practical effect is MIME-structure tampering: a message whose parts a scanning gateway and a receiving client parse differently, which can hide a payload from content inspection while it still renders to the recipient, plus header injection within the part. It is also reachable by an end user in the common pattern where an integration forwards an end user's attachment metadata into Plunk.

## Workaround

Reject CR and LF in `contentType` before building the message, matching the existing `filename`/`contentId` guards.

## Fix

Fixed in 0.19.0, which rejects control characters in attachment header fields.
