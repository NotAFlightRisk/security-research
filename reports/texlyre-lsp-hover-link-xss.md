---
title: DOM XSS in LSP hover and completion Markdown rendering
summary: A collaborator's shared language server can hide a script in a hover tooltip's link, so pointing at it runs code with access to your TeXlyre projects and Git tokens.
ghsa: GHSA-gm32-8hqc-cfm4
repo: TeXlyre/texlyre
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
score: 5.4
cwes: [CWE-79]
ecosystem: self-hosted
packages:
  - { name: texlyre, affected: '>= 0.10.1, <= 0.14.0', patched: 0.14.1 }
fixes:
  - https://github.com/TeXlyre/texlyre/commit/ea044f8f95f157ac4de35d127a7ecb72a22a4990
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: EterNullSec, role: reporter }
  - { login: fabawi, role: remediation_developer }
timeline:
  - { date: 2026-11-05, event: reported }
  - { date: 2026-11-05, event: patched }
  - { date: 2026-11-05, event: released, note: 0.14.1 }
  - { date: 2026-11-05, event: published }
links:
  - { label: 0.14.1 release notes, url: 'https://github.com/TeXlyre/texlyre/releases/tag/v0.14.1' }
---

## Summary

The LSP hover and completion renderer builds HTML from a language server's `documentation` strings and escapes only `&`, `<` and `>`, not quotes. A markdown link's URL is substituted straight into an `href` attribute, so a quote in the URL breaks out and injects attributes (an event handler) on the `<a>`, which then executes when the user interacts with the rendered tooltip. The language server is attacker-controlled: a collaborator advertises a shared LSP tool over project awareness whose websocket URL is kept verbatim, and once the victim accepts it (the same recipe-sharing flow as the fixed icon XSS, GHSA-gg75), their editor connects to it. This is a distinct sink from GHSA-gg75, unfixed in 0.13.6 and fixed in 0.14.1.

## Proof of concept

The malicious language server returns this as hover or completion documentation:

```
[docs](#" onpointerenter="alert(document.domain))
```

`escapeHtml` leaves the quotes intact (src/extensions/codemirror/lsp/lspHover.ts:20-25), and `renderInline` substitutes the URL into `<a href="$2" ...>` (lspHover.ts:32-35), producing `<a href="#" onpointerenter="alert(document.domain)" ...>`. `renderMarkdown` assigns the result with `container.innerHTML` (lspHover.ts:119) and CodeMirror mounts it live, so the handler fires when the pointer moves onto the link in the tooltip. `[...]( javascript:... )` passes too; there is no protocol check. The hover extension pulls from every active client for the file (`getClientsForFile`, lspHover.ts:165), including an accepted shared server, whose transport URL `normalizeLspTransport` stores unchanged (src/utils/toolConfigUtils.ts:510-514).

## Impact

Code runs in the TeXlyre origin, with access to the victim's stored projects (IndexedDB) and in-memory Git tokens. It needs the victim to accept the collaborator's shared language server and then hover, so it is not a drive-by.
