---
title: Unauthenticated panic in the DNSTap fast decoder
summary: One eleven-byte frame sent to the open dnstap port crashes the whole collector, and every pipeline and output goes down with it.
ghsa: GHSA-q93h-3h7f-7cg6
repo: dmachard/DNS-collector
severity: medium
cwes: [CWE-190]
ecosystem: go
packages:
  - { name: github.com/dmachard/go-dnscollector/v3, affected: '>= 3.0.0, <= 3.3.7' }
fixes:
  - https://github.com/dmachard/DNS-collector/commit/0004be1a177ef4613b4d9dcb1a1d1c45bf94ad30
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: dmachard, role: remediation_developer }
timeline:
  - { date: 2026-11-19, event: reported }
  - { date: 2026-11-19, event: patched }
  - { date: 2026-11-19, event: released, note: 3.3.8 }
  - { date: 2026-11-19, event: published }
links:
  - { label: 3.3.8 release notes, url: 'https://github.com/dmachard/DNS-collector/releases/tag/v3.3.8' }
---

## Summary

The DNSTap fast decoder treats a 64-bit protobuf length field as a signed `int` when it both bounds-checks and slices, so a length of `2^63` or more wraps negative, slips past the check, and panics on the slice. The dnstap collector listens unauthenticated on `0.0.0.0:6000` by default and the fast decoder is on by default, so one crafted frame crashes the whole collector process, taking every pipeline and output with it.

## Details

`DecodeDNSTapWire` (`dnsutils/dnstap_decoder.go`) reads a length-delimited field's length as a `uint64` varint, then guards with `if n <= 0 || int(length) > len(buf[n:])` and slices `val := buf[n : n+int(length)]`. On a 64-bit build any `length` in `[2^63, 2^64-1]` converts to a negative `int`, so the guard (`negative > len`) is false and the slice has its high bound below its low bound. The same `int(<varint>)` pattern is used as a bound at three sites in the function: the top-level field (lines 93/96), the message sub-field (145/148) and the policy sub-field (188/191). None has an upstream check that the value fits in a signed int.

A `panic` is not the error return the caller falls back on: `processFrame` (`workers/dnstapserver.go:567`) calls `DecodeDNSTapWire` on the raw frame, and only an `error` triggers the `proto.Unmarshal` fallback. The panic unwinds past it, and there is no `recover` on the connection-handling path, so the process exits.

## Proof of concept

Built against the published module `github.com/dmachard/go-dnscollector/v3@v3.3.7` and called the exported decoder with one length-delimited field (tag `0x0A`) whose length varint is `2^63`:

```go
frame := []byte{0x0A, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}
dm := &dnsutils.DNSMessage{}
dnsutils.DecodeDNSTapWire(frame, dm)
```

```
panic: runtime error: slice bounds out of range [:-9223372036854775798]
  .../go-dnscollector/v3@v3.3.7/dnsutils/dnstap_decoder.go:96
```

Over the wire this is one dnstap data frame after the standard unauthenticated framestream handshake (content type `protobuf:dnstap.Dnstap`) to the default `0.0.0.0:6000` listener.

## Impact

Any host that can reach the dnstap port sends roughly eleven bytes and the collector crashes. For a tool whose job is DNS logging and anomaly detection, that silences all telemetry on demand, and the same frame restarts the crash after any supervisor brings it back. The fix is to compare and slice in the unsigned domain, or reject a `length` that exceeds the remaining buffer before narrowing it to `int`.
