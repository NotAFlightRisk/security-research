---
title: Unauthenticated SQL injection via TraceQL regex filters
summary: A backslash in a TraceQL regex filter breaks out of the query string, so anyone who can reach the reader can run their own SQL against ClickHouse.
ghsa: GHSA-w49g-c353-q3rg
repo: metrico/gigapipe
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
score: 7.5
cwes: [CWE-89]
ecosystem: go
packages:
  - { name: github.com/metrico/qryn/v5, affected: '<= 5.6.1', patched: 5.6.2 }
fixes:
  - https://github.com/metrico/gigapipe/commit/47819ba5509c9d92d50683b9746e5f97ca7fbe50
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: rita7lopes, role: remediation_developer }
timeline:
  - { date: 2026-11-03, event: reported }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-11-09, event: released, note: 5.6.2 }
  - { date: 2026-11-09, event: published }
links:
  - { label: 5.6.2 release notes, url: 'https://github.com/metrico/gigapipe/releases/tag/v5.6.2' }
---

## Summary

The TraceQL metrics endpoints build their ClickHouse query by string interpolation. For the `=~` and `!~` filter operators, the query builder escaped only the single quote in the caller's value, not the backslash. A backslash in the value can therefore end the generated string literal early, and the rest of the value runs as part of the query. Authentication is off by default, so anyone who can reach the reader can run their own SQL.

## Affected endpoints

Any TraceQL metrics query with a regex filter, served by:

- `GET /api/metrics/query_range` and `GET /tempo/api/metrics/query_range`
- `GET /api/metrics/query` and `GET /tempo/api/metrics/query`

This includes `rate()`, the `*_over_time()` functions, `histogram_over_time()`, `compare()`, and the exemplar queries that go with them.

## Proof of concept

```
GET /api/metrics/query_range?q={span.foo=~"\\"}|rate()&start=1700000000&end=1700000100
```

The TraceQL string `"\\"` decodes to a single backslash, which the builder rendered as `match(val, '\')`. The backslash escapes the closing quote, so the literal never ends and ClickHouse rejects the query. A value that combines a backslash with a quote ends the literal cleanly instead, and whatever follows it runs as SQL.

## Impact

An unauthenticated caller can run their own `SELECT` statements on ClickHouse, using the reader's account. This needs only one filter, and the results come back in the normal response. It allows reading any table that account can read: on a default Docker setup that connects as the unrestricted `default` user, that means every database on the server. Depending on the account's grants and the server's settings, table functions such as `file()` or `url()` may also be reachable.

The `by()` label keys used the same incomplete escaping. They were not exploitable, because the TraceQL lexer rejects quotes and backslashes in label names, but they now use the same escaping as everything else.

## Patches

Fixed in 5.6.2. The regex filters and `by()` label keys are now escaped the same way as the other operators.

## Workarounds

If you cannot upgrade straight away:

- Enable basic auth (`QRYN_LOGIN` and `QRYN_PASSWORD`), or keep the reader off untrusted networks.
- Connect the reader to ClickHouse with a read-only account that can read only Gigapipe's database.

Both are worth doing after upgrading too.

## Credit

Reported by @NotAFlightRisk.
