---
title: Cubic regex backtracking in the highlight helper
summary: Highlighting a word in text stuffed with copies of it and a run of quotes takes seconds, so a few small requests can tie up every Padrino worker.
ghsa: GHSA-3345-9xcr-8cjw
repo: padrino/padrino-framework
severity: medium
cwes: [CWE-1333]
ecosystem: rubygems
packages:
  - { name: padrino-helpers, affected: '<= 0.18.3', patched: 0.18.4 }
fixes:
  - https://github.com/padrino/padrino-framework/pull/2517
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: nesquena, role: remediation_developer }
timeline:
  - { date: 2026-11-04, event: reported }
  - { date: 2026-11-04, event: triaged }
  - { date: 2026-11-04, event: patched }
  - { date: 2026-11-04, event: released, note: 0.18.4 }
  - { date: 2026-11-04, event: published }
---

## Summary

The `highlight` helper builds a regex with a negative lookahead that backtracks cubically, so highlighting a word in text that holds many copies of that word followed by a run of quotes with no `>` pins the thread for seconds. An app that highlights a user's search term inside attacker-influenced content can be stalled by one small request.

## Proof of concept

`highlight` (`padrino-helpers/lib/padrino-helpers/format_helpers.rb:221`) runs `text.gsub(/(#{match})(?!(?:[^<]*?)(?:["'])[^<>]*>)/i, ...)`. `match` is `Regexp.escape`'d, so this is backtracking, not pattern injection. The lookahead pairs a lazy `[^<]*?` with a greedy `[^<>]*` ended by a required `>`; when the text after a match has many quotes and no `>`, the engine retries the scan at every quote, and that repeats at every occurrence of the word.

```ruby
highlight(("a " * n) + ("'" * n), "a")
```

Timing that regex on its own: 300 bytes 0.007s, 600 bytes 0.038s, 1200 bytes 0.29s, 2400 bytes 2.3s, 4800 bytes 20s. Each doubling is about 8x, so it's cubic. One ~5 KB request ties a worker up for ~20 seconds, and a few at once exhaust the pool.

## Impact

Any app that calls `highlight` on text an attacker can influence, the usual case being a search term highlighted in page content, can have a request thread pinned for seconds by a small input, so a handful of requests is a denial of service. Anchoring the lookahead or capping the scanned length closes it.

## Patches

Fixed in padrino-helpers 0.18.4 ([#2517](https://github.com/padrino/padrino-framework/pull/2517)). `highlight` now splits the text into tags and the text between them and highlights only the text, in time proportional to its length. The same release also makes `number_with_delimiter` linear on long runs of digits.

## Workarounds

Until you can upgrade, cap the length of text passed to `highlight` (for example, truncate it to a few hundred characters first), or don't call `highlight` on text that visitors can influence.
