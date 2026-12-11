---
title: A CSS length in a style attribute drives an unbounded string allocation
summary: A 40-byte style attribute like margin-top:2000000000em makes inscriptis try to build a 2 GB string, so one small page can crash anything converting untrusted HTML to text.
ghsa: GHSA-4wxf-43cv-cfxx
repo: weblyzard/inscriptis
severity: medium
cwes: [CWE-400, CWE-789]
ecosystem: pypi
packages:
  - { name: inscriptis, affected: '<= 2.7.4', patched: 2.7.5 }
fixes:
  - https://github.com/weblyzard/inscriptis/pull/132
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: AlbertWeichselbraun, role: remediation_developer }
timeline:
  - { date: 2026-09-27, event: reported }
  - { date: 2026-09-28, event: triaged }
  - { date: 2026-09-29, event: patched }
  - { date: 2026-09-29, event: released, note: 2.7.5 }
  - { date: 2026-09-29, event: published }
links:
  - { label: 2.7.5 release notes, url: 'https://github.com/weblyzard/inscriptis/releases/tag/2.7.5' }
---

## Summary

`get_text()` runs on untrusted HTML under the default config, and it's the documented way to use inscriptis. A CSS length in a `style` attribute on a block element gets turned into an integer and then used straight away as a repeat count for the string inscriptis emits, with no upper bound. So a ~40 byte document can force a multi-gigabyte allocation and take the process down with a `MemoryError`.

## Proof of concept

Installed from PyPI with `pip install inscriptis==2.7.4`:

```python
from inscriptis import get_text

get_text('<p style="margin-top:2000000000em">x</p>')
```

The value goes through `CssParse._get_em`, which returns `round(2000000000)` untouched, into `Canvas.open_block`, which runs `"\n" * (required_newlines - 1)` and tries to build a two billion character string. Under a 1 GiB address-space limit that raises `MemoryError`; with no limit it eats all the host memory.

Output length just tracks the number in the style value, so it scales with the digits you type rather than the size of the input:

```
<p style="margin-top:10000000em">x</p>    ->  ~10 MB output,  38 byte input
<p style="margin-top:2000000000em">x</p>  ->  ~2 GB attempt,   40 byte input
```

## Impact

Anything that runs `get_text()` or `get_annotated_text()` on HTML it doesn't control can be crashed by one small request, no auth needed. Converting scraped or user-submitted HTML is what the library is for, so that input is untrusted by default.

`margin-top`, `margin-bottom`, `padding-left` and the `margin-before`/ `padding-start` aliases all reach the same spot. Units other than `em`/ `rem`/ `qem` get divided by 8 but still allocate at the same order of magnitude.

Issue #63 added `suppress(ValueError)` around these handlers, so a malformed value is caught, but a valid oversized one isn't. As far as I can see `_get_em` has never capped the magnitude.
