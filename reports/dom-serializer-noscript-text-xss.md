---
title: Text in noscript and in raw-text elements inside SVG or MathML is serialized unescaped and can become executable HTML
summary: Escaped text inside noscript, or inside tags like style within SVG or MathML, comes out as live HTML, so untrusted markup can run script even after a sanitiser has passed it.
ghsa: GHSA-q2fm-67v7-6h8w
repo: cheeriojs/dom-serializer
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
score: 6.1
cwes: [CWE-79]
ecosystem: npm
packages:
  - { name: dom-serializer, affected: '<= 3.1.1', patched: 3.1.2 }
fixes:
  - https://github.com/cheeriojs/dom-serializer/commit/a5ecf897298358deb12d1713d9a5b3d4a2ba04fa
  - https://github.com/cheeriojs/dom-serializer/commit/cd8b5fba692708a6881cf6531f3718c1a6ecddd6
  - https://github.com/cheeriojs/dom-serializer/commit/a6e533bdea41748aa909c66aee3da69024736b09
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Abhinab433, role: reporter }
  - { login: fb55, role: remediation_developer }
  - { login: fb55, role: coordinator }
timeline:
  - { date: 2026-09-04, event: reported }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-03, event: released, note: 3.1.2 }
  - { date: 2026-12-03, event: published }
links:
  - { label: 3.1.2 release notes, url: 'https://github.com/cheeriojs/dom-serializer/releases/tag/v3.1.2' }
---

## Summary

dom-serializer lists `noscript` in its `unencodedElements` set, so text nodes whose parent is `noscript` are emitted verbatim with no entity encoding. htmlparser2, the parser the project's SECURITY.md names as the reference, does not parse `noscript` as raw text. Under default options it parses `noscript` content as normal HTML: it decodes entities and builds child elements. So any `<` or `&` that htmlparser2 legitimately puts in a text node under `noscript` is re-emitted unencoded, and re-parsing turns that text back into live markup.

This is the case the project's threat model puts in scope: "Round-trip safety holds for any input parsed by htmlparser2 under default options. The output, when re-parsed, yields a DOM equivalent to the input." It also cuts against "Text content and attribute values are encoded... the serializer treats them as untrusted."

The other members of the set (`style`, `script`, `xmp`, `iframe`, `noembed`, `noframes`, `plaintext`) are raw text in HTML, but they were also left unencoded in parts of SVG and MathML, where browsers read them as markup.

## SVG and MathML

dom-serializer treated some SVG and MathML elements as HTML integration points where browsers do not, for example MathML `foreignObject`, and wrote the text of raw-text elements below them unescaped. Browsers parse those elements as SVG or MathML elements, whose content is markup. The markup can reach the text as entities the parser decoded (`&lt;img ...&gt;`) or as literal markup that the tree holds as text, for example text set by application code.

## Affected versions

dom-serializer 3.1.1 and earlier. Version 0.0.0 is already affected.

## Proof of concept

```js
import { parseDocument } from "htmlparser2";
import render from "dom-serializer";

const input = '<noscript>&lt;img src=x onerror=alert(1)&gt;</noscript>';
const dom = parseDocument(input);   // htmlparser2, default options
const output = render(dom);         // dom-serializer, default options

console.log(output);
// <noscript><img src=x onerror=alert(1)></noscript>
```

`parseDocument(input)` gives a `noscript` holding one text node, `<img src=x onerror=alert(1)>`. `parseDocument(output)` gives a `noscript` holding a real `<img>` element with an `onerror` attribute. The encoded text became live markup, so the round-trip does not hold.

A second shape moves the payload out of `noscript` entirely. `<noscript>&lt;/noscript&gt;<img src=x onerror=alert(1)></noscript>` serializes to `<noscript></noscript><img src="x" onerror="alert(1)"></noscript>`, and a browser with scripting enabled ends `noscript` at the first `</noscript>` and runs the hoisted `<img>`. The first shape's `<img>` stays inert in that browser, as it's still inside `noscript`.

The MathML case, with the same two imports:

```js
const input =
  '<math><foreignObject><plaintext>&lt;/plaintext&gt;&lt;img src=x onerror=alert(1)&gt;</plaintext></foreignObject></math>';

console.log(render(parseDocument(input)));
// <math><foreignObject><plaintext></plaintext><img src=x onerror=alert(1)></plaintext></foreignObject></math>
```

## Impact

A pipeline that parses untrusted HTML with htmlparser2 (or domutils' `getOuterHTML`, which calls this) and serializes it back can turn encoded text inside `noscript` into executable markup: a stored-XSS or sanitizer-bypass primitive. A sanitizer that checks the tree's elements and attributes can miss this, because the affected content is still a text node when the sanitizer inspects it. cheerio's default parse5 path is not affected; the htmlparser2 pairing the threat model documents is.

## Patches

Fixed in 3.1.2 for default HTML rendering. In this mode, dom-serializer escapes text inside `noscript` and uses the enclosing SVG or MathML namespace to decide where HTML rendering resumes, following the HTML integration-point rules: an SVG or MathML element counts only in its own namespace, MathML `annotation-xml` only with an HTML `encoding`, and `mglyph` and `malignmark` inside MathML `mi`, `mo`, `mn`, `ms` and `mtext` stay MathML. The `xmlMode: "foreign"` option keeps its previous handling of integration points, and `encodeEntities: false` still writes text unescaped.

If you use htmlparser2 before 12.0.0, also upgrade htmlparser2. Those versions parse the content of `iframe`, `noembed`, `noframes` and `plaintext` (before 10.0.0 also `xmp`) as markup and decode entities in it, while browsers and dom-serializer treat these elements as raw text. With those htmlparser2 versions, encoded markup in these elements, such as `<iframe>&lt;/iframe&gt;&lt;img src=x onerror=alert(1)&gt;</iframe>`, can still become live markup with dom-serializer 3.1.2. htmlparser2 12.0.0 and later parse these elements as raw text.

## Workarounds

Before serializing, remove all `noscript`, `iframe`, `noembed`, `noframes`, `xmp` and `plaintext` elements, and the `style` and `script` elements that have an `svg` or `math` ancestor.
