---
title: 'expand_shorthand! regex (RE_FUNCTIONS) backtracks exponentially on an unclosed CSS function value'
summary: A few dozen bytes of CSS with an unclosed function in a margin or padding value pin a CPU core for minutes when css_parser expands shorthands, which premailer does while inlining.
ghsa: GHSA-84w7-hpvm-rxx2
repo: premailer/css_parser
severity: medium
cwes: [CWE-1333]
ecosystem: rubygems
packages:
  - { name: css_parser, affected: '>= 1.10.0', patched: '>= 3.2.0' }
fixes:
  - https://github.com/premailer/css_parser/pull/191
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: grosser, role: coordinator }
  - { login: grosser, role: remediation_developer }
timeline:
  - { date: 2026-09-17, event: reported }
  - { date: 2026-09-20, event: patched }
  - { date: 2026-09-20, event: released, note: 3.2.0 }
  - { date: 2026-09-20, event: published }
---

## Summary

`expand_shorthand!` (and the `expand_dimensions_shorthand!` it calls) runs the `RE_FUNCTIONS` regex over declaration values. That regex has a nested quantifier inside a group that can recurse, so on a value that opens a CSS function and never closes it, the match degrades into exponential backtracking. A CSS string of a few dozen bytes pins one CPU core for minutes to hours.

## Proof of concept

From a clean directory against the published gem:

```
gem install css_parser   # 1.21.1

ruby -e '
require "css_parser"
css = "d{margin:a()a(" + ("c" * 40) + "}"     # 55 bytes total
p = CssParser::Parser.new
p.load_string!(css)
p.each_rule_set { |rs, _| rs.expand_shorthand! }
puts "done"
'
```

This never prints `done`. Timings for the value `a()a(` + `c`*n show the doubling:

```
n=22  0.50s
n=24  2.0s
n=26  8.2s
n=28  >20s (killed)
```

Each extra character roughly doubles the work. A benign value of the same length (`margin:` + 400 `c`s) finishes in under a millisecond, so it is the structure, not the size, that hurts.

The leading `a()` matters: `expand_dimensions_shorthand!` only sees the value because the `unmatched_open_parenthesis?` guard looks for one closing paren anywhere after the first opening one. `a()a(cccc…` has that, so it passes the guard, then `a(cccc…` (an unclosed function) is what the regex chokes on.

## Impact

Any code that parses untrusted CSS and then expands shorthands is affected. That includes premailer, whose adapters call `expand_shorthand!` while inlining styles, so an application that runs premailer over attacker-supplied email or user CSS can be stalled by a tiny payload. The property has to be one of the dimension shorthands (`margin`, `padding`, `border-*`), all of which an attacker can name freely.
