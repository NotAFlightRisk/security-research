---
title: 'OwaspHtmlTemplateOutput javascript: URL guard for <a href> bypassed by an embedded tab or newline'
summary: "A tab or newline inside javascript: gets a link past jte's href guard, so an attacker's URL can still run script when someone clicks it."
ghsa: GHSA-mw9h-prf3-cr4h
repo: casid/jte
severity: medium
cwes: [CWE-79, CWE-184]
ecosystem: maven
packages:
  - { name: 'gg.jte:jte', affected: '<= 3.2.4', patched: 3.2.5 }
fixes:
  - https://github.com/casid/jte/commit/f2e8a1fed052972502b4405503cb3fec37b89d12
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: casid, role: remediation_developer }
timeline:
  - { date: 2026-09-23, event: reported }
  - { date: 2026-10-31, event: triaged }
  - { date: 2026-10-31, event: patched }
  - { date: 2026-11-01, event: released, note: 3.2.5 }
  - { date: 2026-11-01, event: published }
links:
  - { label: 3.2.5 release notes, url: 'https://github.com/casid/jte/releases/tag/3.2.5' }
---

## Summary

In `ContentType.Html` mode, jte auto-escapes `${}` output by HTML context and, for `<a href="${url}">`, drops URLs that start with `javascript:`. The check that decides this only skips leading whitespace, so an ASCII tab, newline or carriage return placed inside the scheme keyword slips past it. The value is then written out with only `' " & <` escaped, so the tab and the rest of the URL survive verbatim. Browsers strip tab/newline/CR from a URL before reading the scheme, so the link runs as `javascript:` when clicked.

## Proof of concept

Rendered with the published `gg.jte:jte:3.2.4`, `ContentType.Html`, template `<a href="${url}">Click me!</a>`:

```
javascript:alert(1)      -> <a href="">Click me!</a>              (dropped, as documented)
java<TAB>script:alert(1) -> <a href="java\tscript:alert(1)">...   (not dropped)
java<LF>script:alert(1)  -> <a href="java\nscript:alert(1)">...   (not dropped)
```

The tab/newline is the only thing breaking the literal match; `Escape.htmlAttribute` leaves the tab, the letters and `:` untouched. A browser resolving that href strips the tab and navigates to `javascript:alert(1)`:

```
new URL("java\tscript:alert(1)").protocol  ===  "javascript:"
```

jte's own tests (`javascriptUrl`, `javascriptUrl_uppercase`, `javascriptUrl_mixedcase`) assert these URLs are blocked, including a leading-whitespace case, so the guard is a documented control with an incomplete denylist.

## Impact

An application that renders an attacker-controlled URL in an anchor `href` and relies on jte's built-in protection is exposed to cross-site scripting. The victim has to click the link. `StringUtils.startsWithIgnoringCaseAndWhitespaces` only skips whitespace before the first matched character (`j == 0`), so any whitespace between the scheme letters passes.

## Suggested fix

Apply the same normalisation browsers do before the scheme check: remove ASCII tab, newline and carriage return from the value, then test the prefix. It would also be worth extending the guard beyond `javascript:` (for example `data:` and `vbscript:`) once the value is normalised.
