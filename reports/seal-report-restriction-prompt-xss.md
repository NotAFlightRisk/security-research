---
title: Reflected XSS in Web Report Server restriction prompts
summary: A crafted link to a Seal Report web server runs the attacker's script as whoever opens it, so they can take over that person's session, and that includes an admin's.
ghsa: GHSA-f96j-f33c-hj5r
repo: ariacom/Seal-Report
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N
score: 5.4
cwes: [CWE-79]
ecosystem: nuget
packages:
  - { name: SealReportLibrary.NETCore, affected: '>= 10.0.0, <= 10.2.0', patched: 10.3.0 }
fixes:
  - https://github.com/ariacom/Seal-Report/commit/150402645081567e78e0d5b39ecc1b813347cb8d
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: ariacom, role: remediation_developer }
  - { login: ariacom, role: coordinator }
timeline:
  - { date: 2026-12-07, event: reported }
  - { date: 2026-12-08, event: triaged }
  - { date: 2026-12-08, event: patched }
  - { date: 2026-12-17, event: released, note: 10.3.0 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 10.3 release notes, url: 'https://github.com/ariacom/Seal-Report/releases/tag/v10.3' }
---

## Summary

A prompted restriction value a user types when executing a report is written into the restriction panel's `<input value="...">` without HTML-encoding, so a value like `"><img src=x onerror=alert(document.domain)>` breaks out of the attribute and runs script on the server's origin. Executing a report and supplying prompt values needs no report-design rights, and the values are also read from the query string, so a crafted link runs the script in a logged-in victim's session. Responses carry no Content-Security-Policy.

## Proof of concept

Open any report that prompts at least one text restriction (the default single-line input), type `"><img src=x onerror=alert(document.domain)>` into the restriction field and execute it. The returned HTML contains `value=""><img src=x onerror=alert(document.domain)>"` and the script fires. The same value placed in the query string reproduces it through a GET link, since restriction values are read from both the form and the query (`initReportExecution`), so the payload lands in whichever user opens the link.

## Impact

Script execution in the Web Report Server origin as the viewing user: session theft and actions as that user. On an install exposed behind authentication, a report executor, or anyone who can get a logged-in user to open a link, can reach an administrator this way.

## Details

Report views render through RazorEngineCore (`Seal.Helpers.RazorCoreEngine`, used by every `RazorHelper.CompileExecute`). Its base `RazorEngineTemplateBase.WriteAttributeValue` writes the value out unchanged, and `SealCoreTemplateBase` overrides only `Write(object)` to HTML-encode a bare `@expr`, not `WriteAttributeValue`. So `@expr` in element text is encoded, but `@expr` inside an HTML attribute is emitted raw.

`Restrictions.iShared.partial.cshtml` renders a text restriction as `<input ... value="@restriction.GetHtmlValue(j, showDateKeywords)">`. For a text restriction `GetHtmlValue` returns the submitted value as-is (`ElementDisplayValue`), and that value comes straight from the request (`Request.Form`/`Request.Query` into `InputRestrictions` into `Value1`), so it is fully attacker-controlled and reaches the attribute through the unencoded path.

Every template shares this attribute path, so encoding in `WriteAttributeValue` (unless the value is already `RawContent`) would close the whole class. It looks like a regression from replacing the Antaris RazorEngine fork, whose attribute writes were encoded.

## Patches

Fixed in Seal Report 10.3 (commit 15040264). `SealCoreTemplateBase.WriteAttributeValue` now HTML-encodes the value of an `@expr` written inside an HTML attribute, unless it is raw content (`@Raw`, `@Include`). This covers every `attr="@..."` of the views, the custom views of a repository included. Versions before 10.0 (Antaris RazorEngine) encoded the attribute values and are not affected.

## Workarounds

None: upgrade to 10.3.
