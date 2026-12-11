---
title: Stored XSS via sys.doc documentation link targets
summary: A minion can hide a script in its sys.doc link targets that runs as the SaltGUI admin who reads the docs and hovers the link, which hands it the Salt master.
ghsa: GHSA-pr7r-5wv5-qwjm
repo: erwindon/SaltGUI
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H
score: 7.2
cwes: [CWE-79]
ecosystem: self-hosted
packages:
  - { name: erwindon/SaltGUI, affected: '<= 1.34.0', patched: 1.35.0 }
fixes:
  - https://github.com/erwindon/SaltGUI/commit/56a22805b8154d553c1e88c0aba10329cb44759e
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: erwindon, role: remediation_developer }
timeline:
  - { date: 2026-11-10, event: reported }
  - { date: 2026-11-10, event: triaged }
  - { date: 2026-11-10, event: patched }
  - { date: 2026-11-10, event: published }
  - { date: 2026-11-16, event: released, note: 1.35.0 }
links:
  - { label: 1.35.0 release notes, url: 'https://github.com/erwindon/SaltGUI/releases/tag/1.35.0' }
---

## Summary

`sys.doc` output is rendered by building HTML from the module docstring. For each external-link reference in the docstring (`.. _name: target`), SaltGUI emits `<a href='TARGET' ...>` with the target interpolated into a single-quoted attribute and no quote escaping. The earlier escaping step only handles `<`, `>` and `&`, so a `'` in the target closes the attribute and adds an event handler. A minion controls its own `sys.doc` response, so a crafted docstring runs script in the viewing admin's session.

## Proof of concept

`_formatDocumentation` (`saltgui/static/scripts/output/OutputDocumentation.js`) escapes `<`/`>`/`&`, then for each `.. _link: target` reference does:
```js
pOut = pOut.replace(link + "_", "<a href='" + target + "' target='_blank' rel='noopener'>" + link + "</a>");
```
The result is written with `pOutputContainer.innerHTML +=`. `target` keeps its single quotes.

A minion returns a `sys.doc` docstring containing a reference line and a use of it:
```
.. _docs: x' onmouseover='alert(document.cookie)
See docs_ for details.
```
`target` becomes `x' onmouseover='alert(document.cookie)`, so the rendered anchor is `<a href='x' onmouseover='alert(document.cookie)' ...>`. No `<` or `>` is needed, so the text-only escaping does not help. Hovering the link fires the handler. `Utils.escapeHtml` (which also escapes quotes) is used for the minion id on the same line but not for the target.

## Impact

A minion, or anyone who can set a minion's `sys.doc` response, runs JavaScript in the SaltGUI admin's session when the admin runs `sys.doc` and interacts with the rendered link, which means control of the Salt master through the admin's token. Needs the admin to run `sys.doc` and hover the link, so medium and interaction-gated. Distinct code path from GHSA-c6f8-4mgc-458g (grain rendering in `Panel.js`), same class. Sink confirmed at HEAD.
