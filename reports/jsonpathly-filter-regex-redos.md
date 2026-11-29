---
title: 'ReDoS in the filter regex operators (=~, match, search)'
summary: A filter regex like (a+)+$ gets past jsonpathly's pattern check and backtracks for minutes, so one JSONPath query can hang a Node app.
ghsa: GHSA-3v46-5wmv-g87p
repo: atamano/jsonpathly
severity: medium
cwes: [CWE-1333]
ecosystem: npm
packages:
  - { name: jsonpathly, affected: '<= 3.0.1', patched: 3.0.2 }
fixes:
  - https://github.com/atamano/jsonpathly/commit/eea328dbcb7eeac9f157e9aa243b9b6b025d5b23
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: atamano, role: remediation_developer }
timeline:
  - { date: 2026-11-03, event: reported }
  - { date: 2026-11-03, event: patched }
  - { date: 2026-11-03, event: released, note: 3.0.2 }
  - { date: 2026-11-03, event: published }
links:
  - { label: 3.0.2 release notes, url: 'https://github.com/atamano/jsonpathly/releases/tag/v3.0.2' }
---

## Summary

A JSONPath query that uses a filter regex can hang the event loop. The `=~` operator and the `match()` and `search()` functions take a pattern straight from the query, compile it into a live `RegExp`, and run it against a string from the document. The only gate is an RFC 9485 I-Regexp check, which blocks backreferences, lookaround, named groups and word boundaries, but allows nested quantifiers. So a pattern like `(a+)+$` passes and then backtracks catastrophically.

## Proof of concept

```js
const { query } = require("jsonpathly");
query([{ a: "a".repeat(40) + "!" }], '$[?search(@.a,"(a+)+$")]');
```

`search()` runs `new RegExp("(a+)+$", "u").test("aaaa...a!")` (src/handler/functions.ts:108). The `$` can never match past the `!`, so V8 tries every way to split the run of `a`s, which is exponential in its length. About 29 `a`s already takes ~8 seconds, and the time roughly doubles for every couple of characters added, so 40 hangs for minutes. `isValidIRegexp` (functions.ts:45) lets the pattern through because it only checks interoperability, not backtracking. `match()` (functions.ts:91) and the `=~` operator (comparators.ts:138) have the same gap.

## Impact

Where an app evaluates user-supplied JSONPath - a query builder, a filter parameter - one request hangs the single Node event loop and denies service to everyone else. The attacker supplies the query; the long string can sit in the same request's document or any field the filter walks.

## Patches

Fixed in **jsonpathly 3.0.2**. Upgrade with `npm install jsonpathly@^3.0.2`.

`=~`, `match()` and `search()` no longer run the pattern on the native backtracking engine. The pattern is compiled into a Thompson NFA and simulated without backtracking (Pike VM, boolean result), so matching costs O(string length x pattern size) whatever the pattern; single characters are still tested with a native `RegExp` to keep JavaScript semantics for classes, `\p{...}`, case folding and the `s` flag. The proof of concept above now completes in a few milliseconds.

Patterns are bounded before any native work: at most 1000 characters, 16 `\p{...}` escapes and 1000 compiled instructions; larger patterns match nothing, like invalid ones. The validation path and the compiled-program cache were also made safe against V8 sliced-string retention.

## Workarounds

On versions <= 3.0.1, do not pass untrusted JSONPath queries containing `=~`, `match()` or `search()` to `query()` or `paths()`, or reject patterns with nested quantifiers before evaluating them.

## Known limit

Matching time is linear in the string length but proportional to the compiled pattern size. A pathological pattern at the 1000-instruction cap against a multi-megabyte string can still take seconds, which is the usual bound of linear-time regex engines rather than catastrophic backtracking.
