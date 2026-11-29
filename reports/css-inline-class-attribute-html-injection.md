---
title: Unescaped class attribute value allows HTML injection in inline() output
summary: css-inline writes class values back out without escaping them, so a quote in one breaks out of the attribute and injects live script, and sanitising first doesn't help.
ghsa: GHSA-jh54-c7gc-mvcc
repo: Stranger6667/css-inline
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 6.1
cwes: [CWE-79, CWE-116]
ecosystem: crates-io
packages:
  - { name: css-inline, affected: '<= 0.21.3' }
  - { name: css-inline, affected: '<= 0.21.2' }
  - { name: css-inline, affected: '<= 0.21.2' }
  - { name: css_inline, affected: '<= 0.22.0' }
fixes:
  - https://github.com/Stranger6667/css-inline/commit/e1de61c91cee6c019479dac08201337b93459ff3
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Stranger6667, role: coordinator }
  - { login: Stranger6667, role: remediation_developer }
timeline:
  - { date: 2026-09-27, event: reported }
  - { date: 2026-10-01, event: patched }
  - { date: 2026-10-01, event: released, note: 0.22.0 }
  - { date: 2026-10-14, event: released, note: 0.22.1 for Ruby }
  - { date: 2026-10-14, event: published }
links:
  - { label: Rust 0.22.0 release notes, url: 'https://github.com/Stranger6667/css-inline/releases/tag/rust-v0.22.0' }
  - { label: Python 0.22.0 release notes, url: 'https://github.com/Stranger6667/css-inline/releases/tag/python-v0.22.0' }
  - { label: JavaScript 0.22.0 release notes, url: 'https://github.com/Stranger6667/css-inline/releases/tag/javascript-v0.22.0' }
  - { label: Ruby 0.22.1 release notes, url: 'https://github.com/Stranger6667/css-inline/releases/tag/ruby-v0.22.1' }
---

## Summary

css-inline writes the `class` attribute value into its output without HTML-escaping, unlike every other attribute. A `class` value that contains a double quote ends the attribute early, so HTML passed through `inline()` can break out of `class="..."` and inject arbitrary markup, including script, into the serialized result.

## Proof of concept

```python
import css_inline  # pip install css-inline==0.21.3

html = "<a class='\"><img src=x onerror=alert(1)>'>x</a>"
print(css_inline.inline(html))
# <html><head></head><body><a class=""><img src=x onerror=alert(1)>">x</a></body></html>
```

The `"` in the class value closes `class="`, the `>` closes the `<a>` tag, and `<img ... onerror=...>` becomes a live element in the output. The identical value in any other attribute is escaped: `title='">...'` inlines to `title="&quot;>..."` and stays inert. Only `class` leaks.

The break-out also fires on well-formed, already-encoded input:

```python
print(css_inline.inline('<p class="a&#34;&gt;&lt;svg onload=alert(1)&gt;">hi</p>'))
# <html><head></head><body><p class="a"><svg onload=alert(1)>">hi</p></body></html>
```

Here the source is valid HTML that a sanitizer would emit, yet inlining decodes the entities and re-serializes them raw, turning safe markup back into a live `<svg onload>`.

## Impact

css-inline is used to inline CSS into HTML before rendering, most often for HTML email and for user-authored content. When that HTML is untrusted, anyone who controls a `class` value gets HTML and script injection in the output. Sanitizing before inlining does not help, because inlining un-escapes already-encoded `class` values, so the safe practice of sanitize-then-render is defeated.

The `class` branch in `HtmlSerializer::start_elem` writes `class.value` verbatim while every other attribute goes through the `write_attributes` escaper; routing `class` through that same escaper closes the gap.
