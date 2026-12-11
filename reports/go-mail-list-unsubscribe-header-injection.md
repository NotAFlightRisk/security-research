---
title: Unfiltered List-Unsubscribe helper function can lead to CRLF header injection
summary: A line break in a List-Unsubscribe URI goes straight into the email, so whoever controls part of that link can add their own headers or even rewrite the body.
ghsa: GHSA-w8w6-94hg-2qpm
repo: wneessen/go-mail
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N
score: 7.1
cwes: [CWE-93]
ecosystem: go
packages:
  - { name: github.com/wneessen/go-mail, affected: 0.8.1, patched: 0.8.2 }
fixes:
  - https://github.com/wneessen/go-mail/commit/76dcf240038cc58f306dd4f4733c9e25892dac56
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: 4n86rakam1, role: reporter }
  - { login: Hama1cco, role: reporter }
  - { login: lml20000827, role: reporter }
  - { login: wneessen, role: remediation_developer }
timeline:
  - { date: 2026-09-29, event: reported }
  - { date: 2026-11-02, event: triaged }
  - { date: 2026-11-08, event: patched }
  - { date: 2026-11-08, event: released, note: 0.8.2 }
  - { date: 2026-11-08, event: published }
links:
  - { label: 0.8.2 release notes, url: 'https://github.com/wneessen/go-mail/releases/tag/v0.8.2' }
---

## Summary

The `List-Unsubscribe` helpers write caller-supplied URIs into the header block verbatim, so a carriage return or line feed inside a URI is emitted as a real line break. An application that builds an unsubscribe URI from data it does not fully control can therefore have arbitrary headers, or a whole message body, injected into the outgoing mail. Every other header setter in the library (Subject, custom headers, addresses, filenames) neutralises CR/LF, so a caller has no reason to expect these two helpers to differ.

## Proof of concept

Run against a clean `go get github.com/wneessen/go-mail@v0.8.1`:

```go
package main

import (
	"os"

	"github.com/wneessen/go-mail"
)

func main() {
	msg := mail.NewMsg()
	_ = msg.From("newsletter@example.com")
	_ = msg.To("subscriber@example.com")
	msg.Subject("Weekly digest")
	msg.SetBodyString(mail.TypeTextPlain, "Hello there.")

	// One field of the unsubscribe URI is attacker-influenced.
	uri := "https://app.example/unsub?token=x\r\nReply-To: attacker@evil.test"
	msg.SetListUnsubscribe(uri)

	_, _ = msg.WriteTo(os.Stdout)
}
```

The rendered message contains an injected header line the caller never set:

```text
List-Unsubscribe: <https://app.example/unsub?token=x
Reply-To: attacker@evil.test>
```

A `\r\n\r\n` in the URI instead terminates the header block and injects arbitrary body/MIME content. The same holds for the `additionalURIs` arguments of `SetListUnsubscribeOneClick`; its required `httpsURL` argument is validated with `url.Parse` and is not affected.

## Impact

The injected bytes reach the wire: the message is written into the SMTP DATA stream, whose writer only dot-stuffs leading dots and doesn't strip embedded CR/LF. An attacker who influences any part of an unsubscribe URI (these links usually carry a per-recipient token or address) can add or override headers, for example redirecting replies, or end the header block early and inject their own body into mail the app sends its users. The root cause is that `formatUnsubURIs` only trims the ends of each URI, then stores the value through `SetGenHeaderPreformatted`, which is written with no CR/LF check unlike the `encodeString` path used by every other header.
