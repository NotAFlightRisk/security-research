---
title: Pre-allocation of Vec uses QDCOUNT from header as-is
summary: One 12-byte DNS packet claiming 65535 questions makes hickory-proto reserve about 5.5 MB before it notices there's nothing there, so a flood of them eats memory.
ghsa: GHSA-jwf5-j4q9-4jj8
repo: hickory-dns/hickory-dns
severity: low
cwes: [CWE-400, CWE-770]
ecosystem: crates-io
packages:
  - { name: hickory-proto, affected: '<= 0.26.3', patched: 0.26.4 }
fixes:
  - https://github.com/hickory-dns/hickory-dns/commit/561df0bef650ada689585fb2d757dcd0cdf7bf8d
  - https://github.com/hickory-dns/hickory-dns/commit/52735b6e6905c57cbcb714818c9c5fdc735dc9ab
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: djc, role: remediation_developer }
  - { login: divergentdave, role: coordinator }
timeline:
  - { date: 2026-09-18, event: reported }
  - { date: 2026-09-18, event: triaged }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: released, note: 0.26.4 }
  - { date: 2026-11-24, event: published }
links:
  - { label: 0.26.4 release notes, url: 'https://github.com/hickory-dns/hickory-dns/releases/tag/v0.26.4' }
  - { label: 'The earlier record-section advisory (GHSA-67wc-6jq8-ghrc)', url: 'https://github.com/hickory-dns/hickory-dns/security/advisories/GHSA-67wc-6jq8-ghrc' }
---

## Summary

`Message::read` (the `BinDecodable` impl behind `Message::from_bytes` and `Message::from_vec`) preallocates the queries vector straight from the 16-bit QDCOUNT header field, before any query is parsed: `let count = counts.queries as usize; let mut queries = Vec::with_capacity(count);`. QDCOUNT is attacker-controlled and unchecked against the input length, so a 12-byte packet claiming 65535 queries reserves 65535 x 88 bytes (~5.5 MB) before the first `Query::read` even fails on the missing data.

This is the same memory-amplification class as [GHSA-67wc-6jq8-ghrc](https://github.com/hickory-dns/hickory-dns/security/advisories/GHSA-67wc-6jq8-ghrc). That fix capped the record sections in `read_records` and the helper `read_queries` at `Ord::min(count, 8)`, but the live decoder inlines its own uncapped `with_capacity` for the queries section and never calls `read_queries`, so the query path kept the old behaviour.

## Proof of concept

Against a clean `hickory-proto = "=0.26.3"` from crates.io, with a global allocator that records peak live bytes across one parse:

```rust
// QDCOUNT = 0xFFFF, no query data follows the 12-byte header.
let mut pkt = vec![0u8; 12];
pkt[4] = 0xff;
pkt[5] = 0xff;
let _ = Message::from_bytes(&pkt);
```

Output:

```
size_of::<Query>() = 88
peak alloc, QDCOUNT=0     : 0 bytes
peak alloc, QDCOUNT=65535 : 5767080 bytes
```

The header with QDCOUNT `0xFFFF` forces a single ~5.5 MB reservation; the identical header with QDCOUNT `0` allocates nothing. 65535 x 88 = 5767080.

## Impact

Anything parsing untrusted DNS messages is reachable: a server reading a query, and a client or resolver reading a spoofed response. One small unauthenticated UDP datagram under default configuration forces a multi-megabyte transient allocation, and a flood sustains allocator and memory pressure that can push a constrained process to allocation failure. It is bounded by the 16-bit count, so about 5.5 MB per message rather than unbounded, which is why this is a moderate memory-amplification issue and not a crash. Routing the queries section through the existing `read_queries` helper, or applying the same `Ord::min(count, 8)` cap inline, closes it.
