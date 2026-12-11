---
title: Whitespace header folding bypasses multipart's size and count limits and exhausts CPU
summary: A form upload stuffed with whitespace-only header lines slips past the header limits, so one small request keeps the server busy for seconds.
ghsa: GHSA-jx4h-j67c-r3cr
repo: defnull/multipart
severity: low
cwes: [CWE-400]
ecosystem: pypi
packages:
  - { name: multipart, affected: '<= 2.0.0', patched: 2.0.1 }
fixes:
  - https://github.com/defnull/multipart/commit/80564f45cca6f1ea4b90956ec4b61557e6f8ff30
  - https://github.com/defnull/multipart/commit/6acc6db86221111bf78e05b77c118cd6fd7db6dd
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: defnull, role: remediation_developer }
timeline:
  - { date: 2026-09-23, event: reported }
  - { date: 2026-09-23, event: triaged }
  - { date: 2026-09-25, event: patched }
  - { date: 2026-09-25, event: released, note: 2.0.1 }
  - { date: 2026-11-28, event: published }
links:
  - { label: 2.0.1 release notes, url: 'https://github.com/defnull/multipart/releases/tag/v2.0.1' }
---

## Summary

Parsing a `multipart/form-data` segment header, `multipart` still accepts obsolete header folding: a continuation line that starts with a space or tab. A continuation made of only whitespace is a fixed point. `_on_segment_headerline` pops the previous header, re-joins it and appends the same value back, so the header never grows and the header count never goes up. That means the two limits meant to bound this, `max_header_size` and `max_header_count`, never fire, and a single segment can carry an unbounded number of continuation lines. Each one re-decodes, splits and re-encodes the preceding header, so a small request keeps a worker busy for seconds.

## Proof of concept

Against `multipart==2.0.0` from PyPI, default config:

```python
import io, time
from multipart import parse_form_data

body  = b"--X\r\n"
body += b'Content-Disposition: form-data; name="x"\r\n'
body += b" \r\n" * 1_600_000  # whitespace-only continuation lines

env = {
    "REQUEST_METHOD": "POST",
    "CONTENT_TYPE": "multipart/form-data; boundary=X",
    "CONTENT_LENGTH": str(len(body)),
    "wsgi.input": io.BytesIO(body),
}

t = time.process_time()
parse_form_data(env)
print(time.process_time() - t)  # ~2.3 s of CPU for a 4.8 MB body
```

A benign 4.8 MB upload parses in about 8 ms, so the crafted body costs roughly 270 times more CPU per byte, and it scales linearly with body size (about half a CPU-second per megabyte, bounded by nothing in the parser). Lowering `headersize_limit` or `header_limit` doesn't change it, because a folded whitespace line keeps the header both small and flat in count. `parse_form_data(strict=True)` doesn't help either: the WSGI helper never forwards `strict` to the parser, so only `MultipartParser(..., strict=True)` used directly rejects the folding.

## Impact

A remote, unauthenticated attacker can burn CPU on any WSGI or ASGI app that parses multipart forms through `parse_form_data`, with a small request, an ordinary form content type and no non-default options. Counting every continuation line against `max_header_count`, or forwarding `strict` through `parse_form_data`, closes it.

## Patches

The fix rejects empty or whitespace-only header continuation lines, even in non-strict mode. Those should never appear in a legitimate multipart stream. It also ensures that any acceptable continuation header line contributes at least two bytes to the header value, which is limited by `max_header_size`. Enabling strict mode or upgrading to a fixed version mitigates the issue.
