---
title: 'HTML-to-Markdown image rule interpolates alt/src/title unescaped, allowing XSS in rendered output'
summary: A web page can hide HTML in an image's alt text that comes through Defuddle's Markdown conversion, so an app that renders the result with a raw-HTML renderer runs the page's script.
ghsa: GHSA-9hqg-h8fp-p6rx
repo: kepano/defuddle
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 6.1
cwes: [CWE-79, CWE-116]
ecosystem: npm
packages:
  - { name: defuddle, affected: '<= 0.19.4', patched: 0.19.5 }
fixes:
  - https://github.com/kepano/defuddle/pull/396
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: kepano, role: remediation_developer }
timeline:
  - { date: 2026-09-26, event: reported }
  - { date: 2026-09-26, event: patched }
  - { date: 2026-10-10, event: released, note: 0.19.5 }
  - { date: 2026-11-18, event: published }
links:
  - { label: 0.19.5 release notes, url: 'https://github.com/kepano/defuddle/releases/tag/0.19.5' }
---

## Summary

Defuddle extracts the main content of an untrusted web page, and its HTML-to-Markdown conversion (`defuddle/node`, `defuddle/full`, and the `--markdown` CLI) builds image Markdown by interpolating the source element's `alt`, `src` and `title` attributes straight into `![alt](src "title")` with no escaping. All three come from the attacker-controlled page. An `alt` value can close the image and start a new line, so the attacker can emit arbitrary Markdown or a raw HTML block into the converted output. When that output is rendered by a Markdown renderer that passes raw HTML through (for example `marked` in its default configuration), it becomes cross-site scripting.

The sibling anchor rule is not affected: its label is escaped and its destination goes through `formatMarkdownLinkDestination`, which validates the scheme and escapes structural characters. The library even installs a custom `turndownService.escape` override to keep Markdown output safe. The image and figure rules were simply missed by that hardening, so they are the outlier against the project's own pattern.

## Proof of concept

With the package installed from npm, convert an attacker page through the documented Markdown path:

```
import { Defuddle } from 'defuddle/node';
import { marked } from 'marked';

const alt = 'x)&#10;&#10;<img src=x onerror=alert(document.domain)>&#10;&#10;![y](z';
const page = '<article><h1>Article</h1>'
  + '<p>' + 'filler text here now '.repeat(30) + '</p>'
  + '<p><img src="https://example.com/p.png" alt="' + alt + '"></p>'
  + '<p>' + 'filler text here now '.repeat(30) + '</p></article>';

const res = await Defuddle(page, 'https://attacker.example/', { markdown: true });
console.log(marked.parse(res.content));
```

The converted Markdown contains a standalone line `<img src=x onerror=alert(document.domain)>`, and `marked.parse` renders it as a live `<img ... onerror=...>` that fires with no user interaction.

## Impact

An application that clips or imports untrusted pages with Defuddle's Markdown output and then renders that Markdown is exposed to stored/reflected XSS. This is the same "downstream renders the output without extra sanitization" model as the previously fixed extractor advisory, but on the Markdown output path rather than the HTML one.

## Caveat

Exploitation as XSS depends on the consumer's Markdown renderer allowing raw HTML or `javascript:` links, which `marked` does by default. Renderers that escape raw HTML still receive attacker-injected Markdown (links, images, layout), so the injection itself always occurs.
