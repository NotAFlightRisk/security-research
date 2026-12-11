---
title: Str pane renders unescaped input as HTML, contrary to its documented raw-text contract
summary: Panel's Str pane is meant to show plain text but renders it as HTML, so an app showing someone else's text through it runs their script in the viewer's browser.
ghsa: GHSA-fwj9-wv8q-h7x9
repo: holoviz/panel
severity: medium
cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 4.7
cwes: [CWE-79]
ecosystem: pypi
packages:
  - { name: panel, affected: '< 1.9.6', patched: 1.9.6 }
  - { name: panel, affected: '>= 1.10.0, < 1.10.2', patched: 1.10.2 }
  - { name: panel, affected: '>= 1.11.0, < 1.11.2', patched: 1.11.2 }
fixes:
  - https://github.com/holoviz/panel/commit/98003dde447ce1dbf6aaa9ba8dacec41bb1a0b08
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: philippjfr, role: remediation_developer }
timeline:
  - { date: 2026-09-23, event: reported }
  - { date: 2026-12-01, event: patched }
  - { date: 2026-12-01, event: released, note: '1.11.2, 1.10.2 and 1.9.6' }
  - { date: 2026-12-01, event: published }
links:
  - { label: 1.11.2 release notes, url: 'https://github.com/holoviz/panel/releases/tag/v1.11.2' }
---

## Summary

The `Str` pane documents itself as showing text verbatim: "Unlike Markdown and HTML, a `Str` is interpreted as a raw string without applying any markup". In practice it renders its input as live HTML, so an app that passes an attacker-influenced string to `pn.pane.Str(...)` hands that attacker script execution in the viewer's browser.

`Str._transform_object` (panel/pane/markup.py) builds `'<pre>' + str(obj) + '</pre>'` without escaping `obj`, then runs `html.escape()` over the whole string. That `escape()` is not a security boundary, because the browser-side model undoes it. In panel/models/html.ts, `html_decode()` runs `DOMParser().parseFromString(text, "text/html").documentElement.textContent`, which decodes the entities back to the original markup, and `set_html()` assigns the result straight to `container.innerHTML`. Any `<script>` in the input is then re-run by `run_scripts()`, which is on by default. So the single `escape()` cancels against `html_decode()` and the net effect is `innerHTML("<pre>" + obj + "</pre>")`.

The pane's own unit test only checks the intermediate `model.text`, so the wire value looks escaped while the rendered DOM is not.

## You are affected when

You run Panel 1.9.5 or earlier, 1.10.0 to 1.10.1, or 1.11.0 to 1.11.1 and **all** of the following are true:
- Your app passes text that someone other than the app author can influence (query parameters, uploaded file contents, database values, other users' messages) to `pn.pane.Str`.
- A victim views the page where that text is rendered. For reflected input, the victim opens a link crafted by the attacker.

## You are not affected when
- `Str` only displays text produced by your own code.
- You escape the text yourself before passing it to `Str`.

## Proof of concept

```python
import panel as pn

# Str is documented as "a raw string without applying any markup".
s = pn.pane.Str('<img src=x onerror=alert(document.domain)>')
print(s._transform_object(s.object)['object'])
# -> &lt;pre&gt;&lt;img src=x onerror=alert(document.domain)&gt;&lt;/pre&gt;
```

On the client, `html_decode()` turns that wire value back into `<pre><img src=x onerror=alert(document.domain)></pre>` and assigns it to `innerHTML`, so the `onerror` handler fires. I confirmed it live against `panel serve` of 1.9.4 in a headless Chromium: an app that renders a query parameter through `pn.pane.Str`, opened at `?c=<img src=x onerror="document.title='XSS'">`, runs the handler and changes the document title.

## Impact

Only applications that pass untrusted input to `pn.pane.Str` are affected. Any Panel app that shows attacker-influenced text through `Str` (a database value, a filename, a username, another user's message) is open to stored or reflected cross-site scripting. `Str` has no `sanitize_html` option, so there's no safe way to render it right now: a caller who wants text has to escape it themselves, which the documented contract says is unnecessary.

Escaping the object before it reaches `innerHTML` (`'<pre>' + escape(str(obj)) + '</pre>'`) closes the hole and leaves the intended text output unchanged. Panes that are meant to render markup, such as `Markdown`, `HTML` and `Alert`, render HTML by design and are not covered by this advisory.

## Patches

Fixed in Panel 1.9.6, 1.10.2 and 1.11.2, released on 2026-12-01. The `Str` pane now escapes its text before rendering it.

## Workarounds

Escape text before passing it to `Str`, for example with `html.escape`.
