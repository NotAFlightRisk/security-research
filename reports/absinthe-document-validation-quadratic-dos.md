---
title: Quadratic-time denial of service in document validation
summary: One GraphQL query with a few thousand variables or operations keeps a BEAM scheduler busy for seconds before it even runs, and it needs no login.
ghsa: GHSA-qp6v-cp4h-xg9f
repo: absinthe-graphql/absinthe
severity: high
cvss: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N
score: 8.7
cwes: [CWE-407]
ecosystem: hex
packages:
  - { name: absinthe, affected: '< 1.13.0', patched: 1.13.0 }
fixes:
  - https://github.com/absinthe-graphql/absinthe/commit/c139a6ff77271aad665492c98841989729f25d07
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: arpitjain099, role: reporter }
  - { login: EQSTLab, role: reporter }
  - { login: benwilson512, role: remediation_developer }
  - { login: cschiewek, role: remediation_developer }
timeline:
  - { date: 2026-11-23, event: reported }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-03, event: released, note: 1.13.0 }
  - { date: 2026-12-03, event: published }
links:
  - { label: 1.13.0 release notes, url: 'https://github.com/absinthe-graphql/absinthe/releases/tag/v1.13.0' }
---

## Summary

Absinthe validates every document by checking that operation, variable, argument and input-object-field names are unique, and each check counts duplicates with an `Enum.count`/`Enum.filter` run once per element of the same list, which is O(n²) in the number of names. A single unauthenticated GraphQL request carrying a few thousand variable or operation definitions therefore burns seconds of CPU on one scheduler before execution begins, and a larger document stalls the node. This is the same quadratic name-uniqueness weakness that was fixed for fragments in 1.10.2 (GHSA-9mhv-8h52-q7q2); that fix changed only `unique_fragment_names.ex` and left the four sibling phases on the old algorithm.

## Proof of concept

Installed `absinthe` 1.12.0 from Hex with a trivial schema and the default pipeline, then timed one `Absinthe.run/2` on `query Q($a0:Int,$a1:Int, ... ,$aN:Int){ ping }` (N variable definitions, default `token_limit: :infinity`): N=1000 took 111 ms, N=2000 385 ms, N=4000 1527 ms, N=8000 6253 ms, against 0.8 ms for a one-variable document. Each doubling of N roughly quadruples the time, confirming O(n²). Operation names behave identically: `query A0{ping} query A1{ping} ...` with `operationName=A0` took 1021 ms at N=4000. The document does not need to be valid, only parseable, and `__typename` works in place of a schema field so no schema knowledge is required.

## Details

`unique_variable_names.ex` loops over `operation.variable_definitions` and calls `duplicate?/2` for each, which runs `Enum.count(variable_definitions, &(&1.name == variable_definition.name))` over the whole list (lines 48-50). `unique_operation_names.ex` (line 44), `unique_argument_names.ex` (lines 28 and 40) and `unique_input_field_names.ex` (lines 22 and 35) have the identical per-element full-list scan. The fragment phase was rewritten to a single `Enum.frequencies_by` pass (O(n)) for GHSA-9mhv; applying that same change to each sibling closes this.

## Impact

Any Absinthe endpoint that accepts untrusted GraphQL, which is its default use, is reachable by an unauthenticated client. The variable- and operation-name phases run before schema validation, so the attacker needs no valid query and no knowledge of the schema. One large request pins a scheduler for seconds and a handful of concurrent requests exhaust the BEAM, with no default `token_limit` to bound the document.

Affected validations, measured on 1.12.0:

| Document shape | Size | Time |
|---|---|---|
| One operation with many variable definitions | 8,000 variables | ~6 s |
| Many uses of the same undefined variable | 8,000 uses | ~45 s |
| Many operations, each using an undefined variable | 2,000 operations | ~6 s, ~4 million errors |
| Many named operations | 4,000 operations | ~1 s |
| Many arguments on one field, or fields in one input object | 4,000 | ~0.3 s |
| Many operations spreading one large fragment | 1,000 × 1,000 fields | ~0.3 s |

Each time grows roughly fourfold whenever the input size doubles.

## Patches

Fixed in **1.13.0**. These validations now take time proportional to the size of the document:

- Unique operation, variable, argument and input-field names.
- Unused and undefined variables.
- Fragment lookups (`KnownFragmentNames`, `FieldsOnCorrectType`, `NoUnusedFragments`, `VariableTypesMatch`).
- Fragment use tracking.

Each of the documents above now validates in tens to a few hundred milliseconds.

One behavior change: errors for an undefined variable are now reported only against the operations that actually contain it. Previously, a variable could also be reported against unrelated operations in the same document.

## Workarounds

If you cannot upgrade immediately, set `token_limit` on the document pipeline (see the "Token Limits" section of the complexity analysis guide). Choose a value sized to the largest query your clients legitimately send. A limit of a few thousand tokens prevents all of the cases above.

Query complexity analysis (`max_complexity`) does **not** mitigate this, because these validations run before complexity analysis.

## Remaining limitation

Some documents legitimately produce a very large number of validation errors. One example is many operations that each spread a fragment using many undefined variables, which yields operations × variables errors. Absinthe does not currently cap the number of validation errors. Applications that accept untrusted documents should set `token_limit` regardless of version.
