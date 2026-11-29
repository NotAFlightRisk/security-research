---
title: Query injection via incomplete value escaping in formatQuery
summary: A backslash before a quote breaks out of the string in formatQuery's Cypher, SpEL and CEL output, so whatever a user types into the builder can rewrite the query.
ghsa: GHSA-g9qh-gcxj-jf82
repo: react-querybuilder/react-querybuilder
severity: medium
cwes: [CWE-116]
kind: sql-injection
ecosystem: npm
packages:
  - { name: react-querybuilder, affected: '<= 8.24.4', patched: '>=8.25.0' }
  - { name: '@react-querybuilder/core', affected: '<= 8.24.4', patched: '>=8.25.0' }
  - { name: '@react-querybuilder/expr', affected: '<= 8.24.4', patched: '>=8.25.0' }
fixes:
  - https://github.com/react-querybuilder/react-querybuilder/commit/48d072a9f5b61db999c2bd78aeba1c52077e66b1
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: jakeboone02, role: coordinator }
  - { login: jakeboone02, role: remediation_developer }
timeline:
  - { date: 2026-10-09, event: reported }
  - { date: 2026-10-11, event: patched }
  - { date: 2026-10-12, event: released, note: 8.25.0 }
  - { date: 2026-10-13, event: published }
links:
  - { label: 8.25.0 release notes, url: 'https://github.com/react-querybuilder/react-querybuilder/releases/tag/v8.25.0' }
---

## Summary

`formatQuery`'s Cypher ("cypher"/"gql"), SpEL ("spel") and CEL ("cel") exporters escape a quote inside a string value with a backslash but never escape the backslash itself. A value that contains a backslash followed by the quote therefore closes the generated string literal, so the rest of the value is parsed as query syntax. A value an ordinary user types into the query builder becomes injected clauses in the exported query.

## Proof of concept

```js
import { formatQuery } from 'react-querybuilder';

// value a user types into the query builder:  \' OR 1=1 //
const query = { combinator: 'and', rules: [{ field: 'name', operator: '=', value: "\\' OR 1=1 //" }] };

formatQuery(query, 'cypher');
// => name = '\\' OR 1=1 //'
```

In the output `name = '\\' OR 1=1 //'`, the `\\` is a single escaped backslash, so the next `'` closes the literal and `OR 1=1` is left as live Cypher with `//` commenting out the trailing quote, giving an always-true condition. The "spel" format produces the same breakout. "sql" is not affected because it doubles the quote instead. Verified against react-querybuilder 8.24.4 installed from npm.

## Impact

An app that builds a Cypher, SpEL or CEL query from a react-querybuilder query and runs the exported string is open to query injection from whatever a user types into a value field, for example an always-true filter that returns every row. The docs present `escapeQuotes` as making string values safe to embed and give no parameterized alternative for these formats, so the gap is in the library's escaping rather than the caller's. Escaping the backslash before the quote fixes it.
