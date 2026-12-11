---
title: Memory exhaustion via unchecked TypedArray length in JSON deserialization
summary: A tiny bit of Seroval JSON can ask for a typed array of any size, and fromJSON allocates it on the spot, eating memory and blocking the server's event loop.
ghsa: GHSA-jp82-f5mq-hwhp
cve: CVE-2026-104845
repo: lxsmnsyc/seroval
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
score: 7.5
cwes: [CWE-770]
ecosystem: npm
packages:
  - { name: seroval, affected: '<= 1.6.2', patched: 1.6.3 }
fixes:
  - https://github.com/lxsmnsyc/seroval/commit/b092202f1a78695d64ea8de6544dfc62527c13de
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: lxsmnsyc, role: coordinator }
  - { login: lxsmnsyc, role: remediation_developer }
timeline:
  - { date: 2026-08-14, event: reported }
  - { date: 2026-08-22, event: triaged }
  - { date: 2026-08-22, event: patched }
  - { date: 2026-08-22, event: released, note: 1.6.3 }
  - { date: 2026-09-19, event: published }
  - { date: 2026-10-02, event: cve }
  - { date: 2026-10-05, event: reviewed }
---

## Summary

`deserializeTypedArray` casts the source node to `ArrayBuffer` without checking it and never bounds the element count. Pass a plain object with a `length` property and it hits the array-like TypedArray constructor, allocating that many elements. The offset guard above it can't stop this: `source.byteLength` is `undefined`, so the comparison is always false.

The length is one integer in the JSON, so a tiny payload can name any allocation size, and it runs synchronously inside `fromJSON`, starving the event loop instead of just slowing one request. `fromCrossJSON` is the same.

Impact is unauthenticated CPU/memory exhaustion for any service deserializing untrusted Seroval JSON: same profile as the array-length and nested-depth DoS issues already fixed here. No confidentiality or integrity impact. `DataView` has the same unchecked cast but throws instead of allocating. A runtime `instanceof ArrayBuffer` check plus a size cap should fix it.
