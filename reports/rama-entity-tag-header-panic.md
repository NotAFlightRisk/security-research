---
title: EntityTag decode skips validation, so a malformed If-Match/If-None-Match value panics on comparison
summary: One malformed header on a request for a file makes rama's file server panic and drop the connection, or takes the whole server down if it was built to abort on a panic.
ghsa: GHSA-vwgc-xrf6-49xj
repo: plabayo/rama
severity: low
cwes: [CWE-248]
ecosystem: crates-io
packages:
  - { name: rama-http-headers, affected: '<= 0.4.0', patched: 0.5.0 }
fixes:
  - https://github.com/plabayo/rama/pull/1217
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: GlenDC, role: remediation_developer }
  - { login: GlenDC, role: coordinator }
  - { login: soundofspace, role: coordinator }
timeline:
  - { date: 2026-09-28, event: reported }
  - { date: 2026-09-28, event: triaged }
  - { date: 2026-09-30, event: patched }
  - { date: 2026-12-13, event: released, note: 0.5.0 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 0.5.0 release notes, url: 'https://github.com/plabayo/rama/releases/tag/rama-0.5.0' }
---

## Summary

`rama-http-headers` decodes the `If-Match` and `If-None-Match` request headers into `EntityTag` values without checking entity-tag syntax. `<EntityTag as FromStr>::from_str` (`src/util/entity.rs`) wraps the raw header bytes and never calls the validating `EntityTag::parse`, so the decode path behind `IfMatch`/`IfNoneMatch` accepts any bytes as a tag. The `tag()` and `is_weak()` accessors then assume a well-formed `"..."` or `W/"..."` value and index the bytes directly, so evaluating a precondition against a malformed tag panics.

## Proof of concept

Installed from crates.io (`rama-http-headers = "=0.4.0"`), using only the public API:

```rust
use rama_http_headers::{ETag, HeaderDecode, IfNoneMatch};
use rama_http_types::HeaderValue;

let raw = vec![HeaderValue::from_static("x")];
let inm = IfNoneMatch::decode(&mut raw.iter()).unwrap();
let etag: ETag = "\"xyzzy\"".parse().unwrap();
inm.precondition_passes(&etag); // panic: slice index starts at 1 but ends at 0
```

Other short values crash in the same accessors: `If-None-Match:` (empty) and `If-None-Match: W`, and `If-Match: x` / `If-Match:` on the strong-comparison path.

## Impact

rama's own static-file service hits this by default. `ServeDir` (`rama-http/src/service/fs/serve_dir/open_file.rs`) decodes both headers with `typed_get` and, for any file that has an ETag, calls `precondition_passes` while evaluating conditional requests. An unauthenticated client can therefore crash the handling of any served request with a one-byte `If-None-Match` header. The panic is memory-safe: under the default unwind it aborts that request's task and drops the connection; a build using `panic = "abort"` terminates the whole server.

## Patches

Fixed in 0.5.0. Every entity tag is now validated as the header is decoded, so a malformed one is an ordinary error and never gets as far as the comparison.
