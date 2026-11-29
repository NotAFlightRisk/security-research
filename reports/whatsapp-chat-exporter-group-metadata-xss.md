---
title: Stored XSS via group metadata in HTML export
summary: Any member of a WhatsApp group you're in can set a group description that runs as JavaScript when you open the HTML export of that chat.
ghsa: GHSA-rfw5-m5mm-hjvx
repo: KnugiHK/WhatsApp-Chat-Exporter
severity: medium
cvss: CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N
score: 6.0
cwes: [CWE-79]
ecosystem: pypi
packages:
  - { name: Whatsapp-Chat-Exporter, affected: '<= 0.13.0', patched: 0.13.1 }
fixes:
  - https://github.com/KnugiHK/WhatsApp-Chat-Exporter/commit/822d74a81cf70648adbe5a128a56a86695e64863
  - https://github.com/KnugiHK/WhatsApp-Chat-Exporter/commit/baeb1f4eb35df935e6e1d0a0c537b483750d476a
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: KnugiHK, role: coordinator }
  - { login: KnugiHK, role: remediation_developer }
timeline:
  - { date: 2026-10-06, event: reported }
  - { date: 2026-10-11, event: patched }
  - { date: 2026-10-11, event: released, note: 0.13.1 }
  - { date: 2026-10-23, event: published }
links:
  - { label: 0.13.1 release notes, url: 'https://github.com/KnugiHK/WhatsApp-Chat-Exporter/releases/tag/0.13.1' }
---

## Summary

The HTML export renders group system messages through Jinja's `| safe` filter, which disables the autoescaping that was added in 0.9.5 to fix GHSA-8c6x-g4fw-8rf4. Group descriptions, group names and participant display names all reach this path straight from the chat database, so a group description containing HTML is written into the report verbatim and runs as script when the victim opens the generated file.

## Proof of concept

`determine_metadata()` builds a "changed the group description to:" string that ends in a literal `<br>` followed by the raw group description (`utility.py`). `_process_metadata_message()` then sets `message.safe = True` whenever the string contains `<br>` (`android_handler.py`), and the template emits `{{ msg.data | safe }}` for such messages (`whatsapp.html`), so autoescaping is skipped. A group description is set by any participant, so the attacker controls the text.

Against the published 0.13.0, a single Android `messages` row with `status = 6`, `message_system.action_type = 27` and `data = <img src=x onerror="alert(document.domain)">`, run through the exporter, produces this in the output HTML:

```
attacker changed the group description to:<br><img src=x onerror="alert(document.domain)">
```

The `<img>` is live markup, not text, so the `onerror` fires on open.

## Impact

Stored XSS in the exported report. The payload is chosen by any member of a group the victim is in and lands in every member's export, so opening a chat export is enough to run attacker JavaScript in the file's origin, reading the exported conversation and other content reachable from that page.
