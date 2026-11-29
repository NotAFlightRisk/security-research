---
title: Stack overflow decoding deeply nested dynamic protobuf messages
summary: A deeply nested protobuf message of about 2 MB crashes any Go program that decodes it into a dynamic.Message of a recursive type, and the crash can't be recovered.
ghsa: GHSA-mm34-2v69-6vg6
repo: jhump/protoreflect
severity: medium
cwes: [CWE-674]
ecosystem: go
packages:
  - { name: github.com/jhump/protoreflect, affected: '<= 1.18.1', patched: 1.19.0 }
fixes:
  - https://github.com/jhump/protoreflect/pull/658
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: jhump, role: coordinator }
  - { login: jhump, role: remediation_developer }
timeline:
  - { date: 2026-10-03, event: reported }
  - { date: 2026-10-05, event: patched }
  - { date: 2026-10-05, event: released, note: 1.19.0 }
  - { date: 2026-10-05, event: published }
links:
  - { label: 1.19.0 release notes, url: 'https://github.com/jhump/protoreflect/releases/tag/v1.19.0' }
---

## Summary

`dynamic.Message.Unmarshal` recurses once per level of message nesting on the wire, with no depth limit, so a deeply nested message of a recursive type crashes the whole process with an unrecoverable `fatal error: stack overflow`. A recursive type is any message with a field of its own type, directly or through a cycle, which is common in real schemas: a comment thread, an expression node, a tree or filesystem entry. Any program that unmarshals untrusted protobuf into such a dynamic message is affected, and one unauthenticated message of roughly 2 MB is enough to take the process down.

## Impact

A Go `fatal error: stack overflow` is not a `panic` and cannot be caught with `recover`, so the entire process exits and every other connection it was serving dies with it. The payload that triggers it is around 2 MB, which fits under gRPC's default 4 MB receive limit, and needs no authentication. This reaches any service that hands network bytes to a `dynamic.Message` of a recursive type: gRPC reflection UIs and proxies, protobuf inspectors, and schema-driven gateways built on this library. `google.golang.org/protobuf` bounds the same recursion with `UnmarshalOptions.RecursionLimit` and returns an error; the limit is not carried into the dynamic decoder, because each nested message is parsed by a fresh `proto.Unmarshal` call that re-enters `dynamic.Message.Unmarshal` with no shared depth budget.
