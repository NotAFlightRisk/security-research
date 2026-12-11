---
title: fast-uri vulnerable to server-side request forgery via repeated hostname percent-decoding
summary: A hostname that's percent-encoded twice gets decoded twice, so a URL that looks harmless can still send the request to localhost or a cloud metadata address.
ghsa: GHSA-fph4-wmhf-6fwf
cve: CVE-2026-75899
repo: fastify/fast-uri
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N
score: 7.5
cwes: [CWE-174, CWE-918]
kind: ssrf
ecosystem: npm
packages:
  - { name: fast-uri, affected: '>= 2.4.1, < 2.4.5', patched: 2.4.5 }
  - { name: fast-uri, affected: '>= 3.1.2, < 3.1.6', patched: 3.1.6 }
  - { name: fast-uri, affected: '>= 4.0.0, < 4.1.3', patched: 4.1.3 }
fixes:
  - https://github.com/fastify/fast-uri/commit/2642290672e7211c990aaed3749c2ce667d0af4f
  - https://github.com/fastify/fast-uri/commit/ae92a4c5d8c4b6c9e447f048d5fcbde7eebd5514
  - https://github.com/fastify/fast-uri/commit/8c15dbe94ec50bb8e595791ebb42c35cef0fd304
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: mcollina, role: remediation_developer }
  - { login: UlisesGascon, role: remediation_reviewer }
timeline:
  - { date: 2026-08-13, event: reported }
  - { date: 2026-08-13, event: triaged }
  - { date: 2026-08-18, event: cve }
  - { date: 2026-08-21, event: patched, note: 4.x }
  - { date: 2026-08-22, event: patched, note: 3.x and 2.x }
  - { date: 2026-08-23, event: released, note: '4.1.3, 3.1.6 and 2.4.5' }
  - { date: 2026-08-23, event: published }
  - { date: 2026-09-02, event: reviewed }
links:
  - { label: 4.1.3 release notes, url: 'https://github.com/fastify/fast-uri/releases/tag/v4.1.3' }
  - { label: 3.1.6 release notes, url: 'https://github.com/fastify/fast-uri/releases/tag/v3.1.6' }
  - { label: 2.4.5 release notes, url: 'https://github.com/fastify/fast-uri/releases/tag/v2.4.5' }
  - { label: 'The earlier fix this bypasses (CVE-2026-6322)', url: 'https://github.com/fastify/fast-uri/security/advisories/GHSA-v39h-62p7-jpjc' }
---

## Summary

`parse()` decodes the host at `index.js:375` and re-escapes only `/ : ? # @`. `recomposeAuthority()` decodes it again at `lib/utils.js:552`, so other double-encoded bytes become live characters in the authority, `.` and `\` being the ones that matter. `normalize()`, `serialize()`, `equal()` and `resolve()` can then return an authority the input never named.

It's an incomplete fix of CVE-2026-6322, whose fix covered the five delimiters rather than the second decode itself. Happy for this to land on that advisory instead if you'd rather.

## Proof of concept

```js
const uri = require('fast-uri') // 4.1.2

uri.resolve('https://allowed.com/api/v1/', '//169%252E254%252E169%252E254/latest/meta-data/')
// 'https://169.254.169.254/latest/meta-data/'
```

`resolve()` is the awkward one: it returns a plain string, never throws, and has no error field to check.

It also shows up without involving a second parser, just `fast-uri` disagreeing with itself:

```js
const out = uri.normalize('http://allowed.com%255Cevil.com/')
// 'http://allowed.com\evil.com/'

uri.parse(out).error
// 'URI authority must not contain a literal backslash.'
```

A literal backslash there is what you fixed in 4.1.1 for CVE-2026-16221.

## Caveat

On `http`/`https`/`ws`/`wss`, `parse()` does set `.error` on that first input, because the `%` makes the internal `new URL()` throw, so anything checking that flag is fine on that path. The gap is that `normalize()`, `serialize()` and `equal()` don't check it (`index.js:425` and `:438` only bail on `malformedAuthorityOrPort`), and `resolve()` has nowhere to report it.

## Impact

`ajv` resolves every `$ref` against the schema's `$id`. With ajv 8.20.0 and a `$ref` of `//169%252E254%252E169%252E254/latest/meta-data/`, which contains no literal IP, `loadSchema()` was asked to fetch `https://169.254.169.254/latest/meta-data/`. That's ajv doing as it's told with the resolver's output rather than a bug in ajv.

## Two others in the same file, probably unrelated

Canonicalisation (`index.js:356-367`) runs before the decode (`index.js:369-377`), so `normalize()` isn't idempotent on the authority: `http://0177.0.0%0D.1/` becomes `http://0177.0.0\r.1/`, then `http://127.0.0.1/`. A raw `\r` is caught, just not the encoded form.

`getIPV6`'s final flush (`lib/utils.js:137-145`) pushes `stringArrayToHexStripped(buffer)` without checking it, and that returns `''` on failure, where `consumeHextets` at `:80-92` does check. So `parse('http://[::1zz]/').host` is `::` with no error set, and `equal('http://[::1zz]/', 'http://[::]/')` is true. `[::1zz]` isn't a valid `IP-literal` under RFC 3986.

Reproduced on 2.4.4, 3.1.5 and every 4.x up to 4.1.2. Happy to test a patch.

## Patches

Fixed in `fast-uri` 2.4.5, 3.1.6, and 4.1.3.

## Workarounds

Reject untrusted URIs whose host component contains an encoded percent sign (`%25`) before passing them to `normalize()` or `resolve()`.
