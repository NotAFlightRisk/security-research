---
title: icalendar parser recurses once per BEGIN line with no depth limit (stack-overflow DoS)
summary: A 73 KB .ics with a few thousand nested components overflows Ruby's stack, and the error slips past a normal rescue, so one upload or feed can kill the request.
ghsa: GHSA-73xg-gp6q-pw5j
repo: icalendar/icalendar
severity: medium
cwes: [CWE-674]
ecosystem: rubygems
packages:
  - { name: icalendar, affected: '<= 2.12.4', patched: 2.12.5 }
fixes:
  - https://github.com/icalendar/icalendar/pull/327
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: rahearn, role: remediation_developer }
timeline:
  - { date: 2026-09-21, event: reported }
  - { date: 2026-09-25, event: triaged }
  - { date: 2026-09-25, event: patched }
  - { date: 2026-09-25, event: released, note: 2.12.5 }
  - { date: 2026-09-25, event: published }
---

## Summary

`Icalendar::Calendar.parse` recurses once for every `BEGIN:` line in the input, with no limit on nesting depth. A small `.ics` string with a few thousand nested components exhausts the Ruby call stack and raises `SystemStackError`. Because `SystemStackError` is not a `StandardError`, the usual `rescue => e` around a parse does not catch it, so the error escapes past application error handling and aborts the request.

## Proof of concept

Install the published gem and run:

```ruby
require "icalendar"

ics = "BEGIN:VCALENDAR\r\n"
ics += "BEGIN:X\r\n" * 8200

Icalendar::Calendar.parse(ics)
# => SystemStackError: stack level too deep
```

On Ruby 3.3.8 the crash appears at about 8,200 nested components, which is roughly a 73 KB payload. No closing `END:` lines are needed, and the threshold scales linearly, so the input stays small.

## Impact

`Parser#parse_component` (`lib/icalendar/parser.rb`) calls itself for each `BEGIN:` it reads, including unknown component names via `add_custom_component`, and nothing caps the depth. An attacker who can hand a calendar to a caller of the parser (an uploaded invite, a subscribed feed, an inbound mail attachment) can make one modest request raise inside `parse`.

`SystemStackError` inherits directly from `Exception`, not `StandardError`, so a caller that guards the parse with `begin ... rescue => e` will not catch it and the exception propagates, failing the request. Repeated requests are a cheap way to keep tripping it.

This is an availability issue only: it is a recoverable per-request exception, not memory corruption, and it affects applications that parse untrusted `.ics` without their own size or nesting limit. A depth limit in `parse_component` (raising a normal `ParseError` past a sane bound) would close it.
