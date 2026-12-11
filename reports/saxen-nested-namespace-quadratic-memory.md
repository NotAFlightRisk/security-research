---
title: Nested namespace declarations cause quadratic memory use and an uncatchable out-of-memory crash
summary: About 120KB of nested XML namespace declarations makes saxen's memory use grow quadratically, and the out-of-memory crash it ends in can't be caught, so the whole process dies.
ghsa: GHSA-6w8c-5m3c-g2m8
repo: nikku/saxen
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
score: 7.5
cwes: [CWE-400, CWE-407, CWE-770]
ecosystem: npm
packages:
  - { name: saxen, affected: '<= 11.1.1', patched: 11.2.0 }
fixes:
  - https://github.com/nikku/saxen/pull/33
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: nikku, role: coordinator }
  - { login: nikku, role: remediation_developer }
timeline:
  - { date: 2026-08-30, event: reported }
  - { date: 2026-09-15, event: triaged }
  - { date: 2026-09-21, event: patched }
  - { date: 2026-09-21, event: released, note: 11.2.0 }
  - { date: 2026-09-21, event: published }
links:
  - { label: 11.2.0 release notes, url: 'https://github.com/nikku/saxen/releases/tag/v11.2.0' }
---

## Summary

With namespace processing on (`parser.ns(...)`), every element that declares a new `xmlns` prefix clones the whole current namespace matrix, and the parent matrix of every open element is kept on a stack until its close tag. Nested declarations accumulate, so the matrix at depth `d` holds all `d` ancestor prefixes. A document nested to depth N, each level declaring its own prefix, clones once per level (O(N²) time) and keeps every level's matrix live at once (O(N²) memory).

Past a certain depth the parse exhausts the heap, and that lands as a V8 `FATAL ERROR: Reached heap limit`, which is not a catchable exception. A `try/catch`, or a Promise rejection handler, around the parse does not save the process.

## Proof of concept

```js
// npm install saxen
import { Parser } from 'saxen';

function doc(depth) {
  let open = '', close = '';
  for (let i = 0; i < depth; i++) {
    open += `<p${i}:e xmlns:p${i}="urn:${i}">`;
    close = `</p${i}:e>` + close;
  }
  return `<root xmlns="urn:root">${open}${close}</root>`;
}

const parser = new Parser({ proxy: true });
parser.ns({});
parser.on('openTag', function() {});
parser.parse(doc(3000));
```

`doc(3000)` is about 120KB of well-formed XML. Run under a 256MB heap (`node --max-old-space-size=256`) it crashes with the heap-limit fatal error and exit code 134. Timing smaller depths shows the shape: depth 500/1000/2000/4000 takes roughly 0.11s, 0.38s, 1.8s, 8s with heap use of 20MB, 61MB, 210MB, 832MB, so both time and memory roughly quadruple each time the depth doubles. A control document nested just as deep but reusing one declared prefix stays flat at a few MB and a few ms, which points at the per-level matrix clone rather than the nesting itself.

## Impact

Any code that parses untrusted XML through saxen with namespaces enabled is exposed, including consumers like moddle-xml and bpmn-js, where a foreign-content container such as `bpmn:extensionElements` carries the nested declarations and the document still parses with no warnings. One request, unauthenticated, around 120KB, takes the whole process down on a memory-limited host, and the crash cannot be caught.

## Caveat

The exact input size that crashes depends on the heap limit, the prefix and URI lengths and whatever else is live, so 120KB is what I measured on a 256MB heap, not a fixed threshold; a bigger heap needs a bigger document. The maintainer recently accepted a DoS of this class on the sibling moddle-xml project (GHSA-x3vc-q6mj-47vp), so I have suggested high but left the CVSS to you. Avoiding the full per-level copy (a mutable matrix with an undo stack, say, keeping the `.ns` snapshot semantics) removes both quadratic terms, though the exact shape is yours since it touches what `.ns` exposes to callbacks.
