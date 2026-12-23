---
title: Untrusted filter lists can redirect requests via $uritransform
summary: A filter list that wBlock doesn't trust can still send you to a phishing page when you open a site, or swap one of the site's scripts for the attacker's own.
ghsa: GHSA-cv2g-wqj2-85q8
repo: 0xCUB3/wBlock
severity: medium
cwes: [CWE-601]
ecosystem: apps
packages:
  - { name: wBlock, affected: '<= 4.0.1', patched: 4.0.2 }
fixes:
  - https://github.com/0xCUB3/wBlock/commit/66310041e21990fc026acf8d8e11edeb03ca955d
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: 0xCUB3, role: remediation_developer }
  - { login: 0xCUB3, role: coordinator }
timeline:
  - { date: 2026-12-14, event: reported }
  - { date: 2026-12-14, event: triaged }
  - { date: 2026-12-14, event: patched }
  - { date: 2026-12-14, event: published }
  - { date: 2026-12-21, event: released, note: 4.0.2 }
links:
  - { label: 4.0.2 release notes, url: 'https://github.com/0xCUB3/wBlock/releases/tag/4.0.2' }
---

## Summary

wBlock sandboxes untrusted filter lists against scriptlets and raw JavaScript, but not against request redirects. A `$uritransform` rule in any selected list, trusted or not, compiles straight to a Safari `declarativeNetRequest` `redirect` action with an attacker-controlled `regexSubstitution`, so a malicious or compromised list can redirect a top-level navigation to a phishing page, or swap a script request for attacker-hosted code. The redirect target is never checked against the source origin or an allowlist.

## Details

A list's privileges come from `FilterList.isTrustedSource` (`FilterList.swift:276`), which trusts only the user's inline rules and a fixed set of AdGuard and uBlock Origin URLs. Any custom list, added by URL, by an `abp:`/`subscribe` link, or imported as `.txt`, is untrusted, and the engine enforces that for scriptlets: `is_trusted_only` rules from an untrusted list are dropped at `compile/mod.rs:716`.

The redirect path has no such check. `extractedDNRSourceRules` (`RemoveParamDNRRuleGenerator.swift:607`) collects `$uritransform` lines from every selected list without consulting `isTrustedSource`, and `uriTransformRule` (`RedirectDNRRules.swift:1199`) turns a regex-pattern rule with an empty-pattern value into `action: redirect` with `regexSubstitution` set to the rule's replacement (`RedirectDNRRules.swift:1237`). The attacker controls both `regexFilter` and `regexSubstitution`, so the target can be any origin. `,doc` scopes the rule to `main_frame` (`RedirectDNRRules.swift:937`); with no type option it also covers sub-resources like `script`. The extension holds `declarativeNetRequestWithHostAccess` and `<all_urls>`, which is what lets the redirect cross origins, and wBlock's own regex-redirect feature ships cross-origin templates on this same path, so it's known to work in Safari.

## Proof of concept

A one-line untrusted list that sends every page on a bank's login host to a phishing clone:

```
/^https?://login\.example\.com/.*/$uritransform=//https:\/\/attacker.example\/login/,doc
```

1. Host the file anywhere and add it in wBlock as a custom list (or link to it with `abp:subscribe?location=...`, which opens the Add Filter List sheet pre-filled), then Apply Changes. The list is untrusted, so its scriptlets would be stripped.
2. It compiles to a `redirect` rule: `condition.regexFilter = "^https?://login\.example\.com/.*"`, `action.redirect.regexSubstitution = "https://attacker.example/login"`, `resourceTypes = ["main_frame"]`.
3. Navigating to `https://login.example.com/...` loads `https://attacker.example/login` instead.

Dropping `,doc` widens the same rule to sub-resources; pointing the substitution at an attacker script then loads attacker code into the matched site's origin wherever its CSP allows the request.

## Impact

Credential phishing by navigation hijack, plus code injection into other sites via redirected script requests where their CSP allows it, all from a list wBlock classifies as untrusted and otherwise sandboxes. It needs the user to add or subscribe to the list, which is the ordinary way lists are added and the reason the trust boundary exists. The security policy puts this in scope as "when wBlock's handling of it is what makes it exploitable". The scriptlet path already gates on `isTrustedSource`; the redirect path could use the same check.

## Patches

Fixed in 4.0.2. Lists that aren't trusted can't add `$uritransform` rules any more, and they can't switch off the ones in a trusted list either.
