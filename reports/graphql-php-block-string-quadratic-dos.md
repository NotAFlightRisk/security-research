---
title: Quadratic-time block string dedent lets a small document exhaust CPU at parse time
summary: One request with a few hundred KB of text in a block string keeps a PHP worker at 100% CPU for tens of seconds, before any query depth or complexity limit is checked.
ghsa: GHSA-3q8h-w9h9-m9mh
repo: webonyx/graphql-php
severity: medium
cwes: [CWE-407]
ecosystem: packagist
packages:
  - { name: webonyx/graphql-php, affected: '< 15.43.1', patched: 15.43.1 }
fixes:
  - https://github.com/webonyx/graphql-php/commit/c1c4a3e17121365db0b3fc4f2031abf3fa3e3f76
  - https://github.com/webonyx/graphql-php/commit/7c043da430a6c29e00fae6858394c3da85d56a24
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: spawnia, role: remediation_developer }
  - { login: spawnia, role: coordinator }
timeline:
  - { date: 2026-09-21, event: reported }
  - { date: 2026-12-02, event: patched }
  - { date: 2026-12-02, event: released, note: 15.43.1 }
  - { date: 2026-12-02, event: published }
links:
  - { label: 15.43.1 release notes, url: 'https://github.com/webonyx/graphql-php/releases/tag/v15.43.1' }
---

## Summary

Parsing a GraphQL document that contains a large block string (`"""..."""`) takes time quadratic in the length of that block string. `BlockString::getIndentation()` walks the raw value one character at a time, and every step calls `Utils::charCodeAt()`, which does `mb_substr($value, $i, 1, 'UTF-8')`. On a UTF-8 string `mb_substr` has to scan from the start to reach position `$i`, so a scan that should be O(n) ends up O(n²). This happens inside `Parser::parse()`, before any validation runs, so the `QueryDepth` and `QueryComplexity` rules can't help here - they only see the AST once parsing is already done.

## Proof of concept

Against a clean `composer require webonyx/graphql-php:15.37.2` on PHP 8.3:

```php
<?php
require 'vendor/autoload.php';
use GraphQL\Language\Parser;

foreach ([20000, 40000, 80000, 160000, 320000] as $n) {
    $query = '{f(a:"""' . str_repeat('A', $n) . '""")}';
    $start = hrtime(true);
    Parser::parse($query);
    printf("%7d chars -> %8.0f ms\n", $n, (hrtime(true) - $start) / 1e6);
}
```

```
  20000 chars ->      315 ms
  40000 chars ->      877 ms
  80000 chars ->     3588 ms
 160000 chars ->    12412 ms
 320000 chars ->    49730 ms
```

Each time the input doubles the time roughly quadruples. The same-sized payload in an ordinary string (`"..."`, which the lexer reads with a byte cursor) parses in about 9 ms at 320000 chars, so the cost is specific to the block-string path, not to big documents in general. The field and argument don't need to exist on your schema - the work is spent before validation.

## Impact

One unauthenticated request with a body of a few hundred kilobytes keeps a worker pinned at 100% CPU for tens of seconds, and because it's quadratic a slightly bigger body costs a lot more. A few of these at once will tie up a PHP-FPM pool. Your security policy counts "a crafted document [that exhausts] resources disproportionate to document size" as in scope, and ~320 KB of input for ~50 s of CPU is pretty disproportionate.

## Suggested fix

`getIndentation()` only ever needs the byte at each position to compare it against CR, LF, tab and space, all of which are single ASCII bytes. Scanning the raw bytes directly (or decoding the value to a code-point array once, up front) makes it linear and brings it in line with the O(n) byte-cursor lexer that reads the rest of the document.
