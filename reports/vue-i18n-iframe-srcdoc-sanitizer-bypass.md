---
title: sanitizeTranslatedHtml allows DOM XSS via iframe srcdoc
summary: An iframe srcdoc attribute gets past vue-i18n's HTML sanitiser, because the browser decodes the escaping again, so a translation rendered with v-html can still run script.
ghsa: GHSA-83rm-6c8r-g728
cve: CVE-2026-118257
repo: intlify/vue-i18n
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N
score: 7.2
cwes: [CWE-79, CWE-116]
ecosystem: npm
packages:
  - { name: vue-i18n, affected: '= 9.14.5' }
  - { name: vue-i18n, affected: '= 10.0.8' }
  - { name: vue-i18n, affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: vue-i18n, affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
  - { name: petite-vue-i18n, affected: '= 9.14.5' }
  - { name: petite-vue-i18n, affected: '= 10.0.8' }
  - { name: petite-vue-i18n, affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: petite-vue-i18n, affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
  - { name: '@intlify/core-base', affected: '= 9.14.5' }
  - { name: '@intlify/core-base', affected: '= 10.0.8' }
  - { name: '@intlify/core-base', affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: '@intlify/core-base', affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
  - { name: '@intlify/core', affected: '= 9.14.5' }
  - { name: '@intlify/core', affected: '= 10.0.8' }
  - { name: '@intlify/core', affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: '@intlify/core', affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
  - { name: '@intlify/vue-i18n-core', affected: '= 9.14.5' }
  - { name: '@intlify/vue-i18n-core', affected: '= 10.0.8' }
  - { name: '@intlify/vue-i18n-core', affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: '@intlify/vue-i18n-core', affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
  - { name: '@intlify/shared', affected: '= 9.14.5' }
  - { name: '@intlify/shared', affected: '= 10.0.8' }
  - { name: '@intlify/shared', affected: '>= 11.1.10, < 11.4.14', patched: 11.4.14 }
  - { name: '@intlify/shared', affected: '= 12.0.0-alpha.4', patched: 12.0.0-alpha.5 }
fixes:
  - https://github.com/intlify/vue-i18n/pull/2679
  - https://github.com/intlify/vue-i18n/commit/12a17e28ac1a06de268484e2eba93c1a35346012
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: lissy93, role: reporter }
  - { login: kazupon, role: remediation_developer }
timeline:
  - { date: 2026-09-22, event: reported }
  - { date: 2026-10-10, event: triaged }
  - { date: 2026-10-10, event: patched }
  - { date: 2026-10-10, event: released, note: '11.4.14 and 12.0.0-alpha.5' }
  - { date: 2026-10-10, event: published }
  - { date: 2026-10-27, event: cve }
  - { date: 2026-10-28, event: reviewed }
links:
  - { label: 11.4.14 release notes, url: 'https://github.com/intlify/vue-i18n/releases/tag/v11.4.14' }
  - { label: 12.0.0-alpha.5 release notes, url: 'https://github.com/intlify/vue-i18n/releases/tag/v12.0.0-alpha.5' }
  - { label: 'The earlier sanitizer advisory (GHSA-x8qp-wqqm-57ph)', url: 'https://github.com/intlify/vue-i18n/security/advisories/GHSA-x8qp-wqqm-57ph' }
---

## Summary

The `escapeParameter` option in `@intlify/core-base` (surfaced as `escapeParameterHtml` in vue-i18n) is documented as a safeguard for rendering translated messages as HTML with `v-html`. When it is on, the fully translated string is passed through `sanitizeTranslatedHtml`, which is meant to remove anything that would run script. It escapes `<` and `>` inside attribute values, but it does not treat `srcdoc` as a nested HTML context. Escaping the value of an `<iframe srcdoc="...">` is exactly the encoding a browser expects there: it decodes the entities and parses the result as a separate document, so a `<script>` inside `srcdoc` executes. This bypasses the fix for CVE-2025-53892 (GHSA-x8qp-wqqm-57ph). The `<img onerror>` vector from that advisory is now neutralised; this one is not. The repo's own regression test (`handle srcdoc attribute`) asserts the escaped `srcdoc` output as the safe result, so the gap is not currently recognised.

## Proof of concept

Against a clean `npm i @intlify/core-base@11.4.12`, rendered as `v-html` would (`el.innerHTML = ...`) in Chromium:

```js
import { createCoreContext, translate, compile } from '@intlify/core-base'

const msg = `<iframe srcdoc="<script>parent.x=1<\/script>"></iframe>`
const ctx = createCoreContext({ locale: 'en', escapeParameter: true, messageCompiler: compile, messages: { en: { m: msg } } })
const out = translate(ctx, 'm', {}, { escapeParameter: true })
// out === '<iframe srcdoc="&lt;script&gt;parent.x=1&lt;/script&gt;"></iframe>'
document.getElementById('app').innerHTML = out
```

`out` is the sanitizer's "safe" output; the browser decodes the `srcdoc` value and runs the script. The same payload written as `<img src=x onerror=...>` (CVE-2025-53892) is correctly neutralised, which confirms this is a new path rather than the old one.

## Impact

An app that renders translation messages as HTML with `escapeParameterHtml`/`escapeParameter` on - the configuration this option exists for - and whose message content can be influenced by users (for example crowdsourced or stored translations) gets DOM-based XSS despite the safeguard.

## Fix

`srcdoc` needs the same handling as `src`/`href`, or its value sanitised as its own document. Escaping alone cannot neutralise an attribute that is itself a nested HTML parsing context.

## Patches

Fixed in 11.4.14 and 12.0.0-alpha.5. The sanitizer now neutralizes the `srcdoc` attribute itself, in the same way as event handler attributes.

v9 and v10 are no longer supported and will not be fixed. Please migrate to v11.

## Workarounds

- Do not render translations that can contain untrusted content with `v-html`. Use component interpolation (`<i18n-t>`) instead.
- Do not put `srcdoc` in translation messages, and do not pass values into it.
