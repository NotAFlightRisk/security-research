---
title: Open redirect in slash.Remover trailing-slash middleware
summary: A link to a site that uses ozzo-routing's trailing slash remover can send whoever clicks it to any other site, which makes a phishing link look like it's from someone you trust.
ghsa: GHSA-qwv5-gg8q-448h
repo: go-ozzo/ozzo-routing
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 6.1
cwes: [CWE-601]
ecosystem: go
packages:
  - { name: github.com/go-ozzo/ozzo-routing/v2, affected: '< 2.5.1', patched: 2.5.1 }
  - { name: github.com/go-ozzo/ozzo-routing, affected: '<= 2.1.4' }
fixes:
  - https://github.com/go-ozzo/ozzo-routing/commit/b57c5c02aa912ead78da56edba754b9d84227132
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: kolkov, role: remediation_developer }
  - { login: kolkov, role: coordinator }
timeline:
  - { date: 2026-11-01, event: reported }
  - { date: 2026-12-17, event: triaged }
  - { date: 2026-12-17, event: patched }
  - { date: 2026-12-17, event: released, note: 2.5.1 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 2.5.1 release notes, url: 'https://github.com/go-ozzo/ozzo-routing/releases/tag/v2.5.1' }
---

## Summary

`slash.Remover` builds its redirect target from the decoded request path and hands it straight to `http.Redirect`, so a request whose decoded path begins with `//` yields a scheme-relative `Location` header that points at an attacker-chosen host. An application that installs the middleware as documented (`r.Use(slash.Remover(...))`) will send visitors who follow a crafted link off-site to the attacker's domain.

A path that decodes to `/\host` does the same, and so does one with a tab between the slashes, because browsers read `/\` as `//` and drop tabs from a URL before they parse it. Every version through 2.5.0 is affected, under both module paths (`github.com/go-ozzo/ozzo-routing/v2` and the older `github.com/go-ozzo/ozzo-routing`).

## Proof of concept

A server using the middleware as shown in its doc comment:

```go
r := routing.New()
r.Use(slash.Remover(http.StatusMovedPermanently))
r.Get("/users", func(c *routing.Context) error { return c.Write("ok") })
http.ListenAndServe("127.0.0.1:8080", r)
```

The attacker gets a victim to open `https://victim.example/%2fattacker.example/`. The browser keeps the `%2f` and sends `GET /%2fattacker.example/`. Go decodes `c.Request.URL.Path` to `//attacker.example/`; `slash.Remover` (remover.go:38) trims the trailing slash and calls `http.Redirect(res, req, "//attacker.example", 301)`; `http.Redirect` reads a value starting with `//` as a network-path reference whose authority is `attacker.example` and writes it to `Location` unchanged:

```
$ curl -si "http://127.0.0.1:8080/%2fattacker.example/" | grep -i ^location
Location: //attacker.example
```

A browser resolves `Location: //attacker.example` against the current scheme and navigates to `https://attacker.example`. A literal `//attacker.example/` request target gives the same result. (A path decoding to three or more leading slashes collapses back to same-origin, so only the two-slash form redirects off-site.)

The other two forms, on 2.5.0:

- `GET /%5cattacker.example/` returns `301` with `Location: /\attacker.example`
- `GET /%09/attacker.example/` returns `301` with `Location: /\t/attacker.example`, where the `\t` is a raw tab

## Impact

Any site running the middleware becomes an open redirect, so a link on the trusted domain sends the victim to the attacker's site. That is a useful phishing and credential-harvesting step, and it can carry OAuth or SSO redirects that allow-list the trusted host. The `%2f`-encoded form also gets past the normalizing reverse proxy the security policy suggests, since proxies forward `%2f` unchanged.

## Patches

Fixed in 2.5.1. `slash.Remover` now cleans the redirect target the way `http.Redirect` cleans a path and collapses leading slashes and backslashes to one, so `Location` is always a path on the same host (`//attacker.example/` goes to `/attacker.example`). The target is sent as an escaped path, so control characters stay percent-encoded (`/%09/attacker.example/` goes to `/%09/attacker.example`). It also picks the redirect status per request - before, the first non-GET request switched the status of later GET requests to 307.

The older module path has no fixed version, so move to `/v2`.

```sh
go get github.com/go-ozzo/ozzo-routing/v2@v2.5.1
```

## Workarounds

If you cannot upgrade, reject request paths that contain `//` or `\` before `slash.Remover` sees them (for example with an `http.ServeMux` in front), or do not use `slash.Remover`. A reverse proxy that forwards `%2f` unchanged does not stop the encoded form.
