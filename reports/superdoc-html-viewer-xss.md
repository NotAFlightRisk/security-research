---
title: Cross-site scripting through HTML documents opened in SuperDoc's HTML document viewer
summary: Opening a crafted HTML file in SuperDoc runs its script in the host app's page, where it can read the app's cookies, storage and session tokens.
ghsa: GHSA-fgcm-vhr7-mwrr
repo: superdoc/docx-editor
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 6.1
cwes: [CWE-79]
ecosystem: npm
packages:
  - { name: superdoc, affected: '>= 2.0.0, < 2.25.0', patched: 2.25.0 }
  - { name: superdoc, affected: '< 1.44.3', patched: 1.44.3 }
  - { name: superdoc, affected: '>= 1.45.0, < 1.47.5', patched: 1.47.5 }
  - { name: '@harbour-enterprises/superdoc', affected: '< 1.47.5', patched: 1.47.5 }
fixes:
  - https://github.com/superdoc/docx-editor/commit/6f8c64763f02eacd8fdef676dca25ec8feedb04c
  - https://github.com/superdoc/docx-editor/pull/8577
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: harbournick, role: remediation_developer }
  - { login: caio-pizzol, role: remediation_developer }
timeline:
  - { date: 2026-10-16, event: reported }
  - { date: 2026-10-20, event: patched }
  - { date: 2026-10-21, event: released, note: 2.25.0 }
  - { date: 2026-12-03, event: released, note: '1.47.5 and 1.44.3' }
  - { date: 2026-12-03, event: published }
links:
  - { label: 2.25.0 release notes, url: 'https://github.com/superdoc/docx-editor/releases/tag/v2.25.0' }
---

## Summary

SuperDoc renders an opened HTML document by assigning the file's raw text to a Vue `v-html` binding with no sanitising, so a document that contains something like `<img onerror=...>` or `<svg onload=...>` runs the attacker's JavaScript in the host page as soon as it's opened. Any app that lets someone open an untrusted `.html`/`.htm` file (or a `text/html` blob) through SuperDoc is affected on default settings. The DOCX path validates hyperlink and image URLs properly - the HTML viewer skips all of that.

## Proof of concept

Installed from npm (`npm install superdoc@2.23.0`) and mounted in a page that has a `#superdoc` element:

```js
import { SuperDoc } from 'superdoc';

const html = '<img src=x onerror="window.pwned = document.domain">';
const file = new File([html], 'report.html', { type: 'text/html' });

new SuperDoc({ selector: '#superdoc', document: file });
```

On mount the image fails to load, `onerror` fires, and the script runs in the page origin (`window.pwned` ends up set to the host's domain). The file is treated as HTML from its name or its `text/html` type (`inferTypeFromName`, `packages/superdoc/src/core/helpers/file.js`), SuperDoc mounts `HtmlViewer` for an HTML document (`packages/superdoc/src/SuperDoc.vue`, `v-if="doc.type === HTML"`), and `HtmlViewer` reads the file with `FileReader.readAsText` then binds the result straight to `v-html` (`packages/superdoc/src/components/HtmlViewer/HtmlViewer.vue:56`), so the markup goes in untouched.

## Impact

The script runs in the host app's origin, with its DOM, cookies, local storage and any SuperDoc session or collaboration tokens on the page. Opening a document someone sent you is the usual way you'd meet content like this, and it needs no click beyond opening the file.

## Caveat

Only the HTML viewer is affected, not the DOCX path. An app that never opens HTML through SuperDoc isn't exposed. Rendering the text in a sandboxed iframe, or sanitising it before the `v-html`, closes it.

## Patches

`superdoc` 2.25.0 and 1.47.5 (and `@harbour-enterprises/superdoc` 1.47.5) remove the HTML document viewer. SuperDoc now rejects HTML documents when they are loaded and reports a `document-init` error through `onException`. DOCX and PDF documents, and the `html` option for providing DOCX content, are unchanged. `superdoc` 1.44.3 carries the same fix for applications that stay on the 1.44 line.

## Workarounds

Until you upgrade, do not open HTML documents from untrusted sources in SuperDoc. A Content-Security-Policy without `'unsafe-inline'` in `script-src` blocks the script paths involved.
