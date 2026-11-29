---
title: 'SSRF via the #:schema document directive'
summary: "A #:schema comment in a TOML file makes tombi fetch whatever URL it names, so linting or opening someone else's file can hit internal services and cloud metadata."
ghsa: GHSA-6wm9-v9g6-3gfp
repo: tombi-toml/tombi
severity: medium
cwes: [CWE-918]
ecosystem: pypi
packages:
  - { name: tombi, affected: '<= 1.7.3', patched: 1.8.0 }
fixes:
  - https://github.com/tombi-toml/tombi/pull/2283
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: ya7010, role: remediation_developer }
timeline:
  - { date: 2026-10-06, event: reported }
  - { date: 2026-10-10, event: patched }
  - { date: 2026-10-10, event: released, note: 1.8.0 }
  - { date: 2026-10-11, event: published }
links:
  - { label: 1.8.0 release notes, url: 'https://github.com/tombi-toml/tombi/releases/tag/v1.8.0' }
---

## Summary

Tombi resolves a `#:schema <uri>` comment at the top of a TOML document and fetches that URI as a JSON schema whenever it lints, formats, or opens the file. The URI is taken straight from the document with no restriction on scheme or address, so processing a `.toml` file written by someone else makes tombi issue an attacker-chosen request. `http`, `https`, and `file` are all accepted, loopback, private, and link-local addresses are not filtered, and HTTP redirects are followed to any host.

## Proof of concept

Point the directive at a listener you control:

```sh
pip install tombi            # 1.7.3
printf '#:schema http://127.0.0.1:9099/pwned\nkey = "value"\n' > evil.toml
python3 -m http.server 9099 &
tombi lint evil.toml
```

The listener receives `GET /pwned` (User-Agent `tombi`). `tombi format` does the same, as does opening the file under the language server. `tombi lint --offline` sends nothing, so the directive is what drives the fetch. Network resolution is on by default and `--offline` (all or nothing) is the only way to stop it.

## Impact

An attacker whose `.toml` file gets linted, formatted, or opened in an editor, say a file in a repo built in CI or reviewed locally, can make the runner reach internal services, arbitrary ports, and cloud metadata endpoints such as `169.254.169.254`, and can follow a redirect from their own host into the internal network. A `file:` URI reads a local file as a schema, a blind existence and parse oracle. References inside a fetched schema are resolved too, so one directive can fan out to several URLs. The response is consumed as a schema, not handed back, so it's semi-blind, but the requested URL and the validation errors it causes show up in diagnostics.
