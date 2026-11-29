---
title: Query synthesises unbounded empty rows from a crafted worksheet row index
summary: A 1.6 KB spreadsheet can make MiniExcel churn out up to two billion empty rows, so an app that reads uploaded files hangs or runs out of memory.
ghsa: GHSA-j5xg-j54g-8mw6
repo: mini-software/MiniExcel
severity: medium
cwes: [CWE-400]
ecosystem: nuget
packages:
  - { name: MiniExcel, affected: '<= 1.46.0' }
fixes:
  - https://github.com/mini-software/MiniExcel/pull/1016
  - https://github.com/mini-software/MiniExcel/pull/1017
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: shps951023, role: coordinator }
  - { login: shps951023, role: remediation_developer }
  - { login: michelebastione, role: remediation_reviewer }
timeline:
  - { date: 2026-09-25, event: reported }
  - { date: 2026-09-26, event: patched }
  - { date: 2026-10-07, event: released, note: 2.0.0-preview.5 }
  - { date: 2026-10-17, event: published }
  - { date: 2026-11-11, event: released, note: 1.47.0 }
links:
  - { label: 1.47.0 release notes, url: 'https://github.com/mini-software/MiniExcel/releases/tag/1.47.0' }
  - { label: 2.0.0-preview.5 release notes, url: 'https://github.com/mini-software/MiniExcel/releases/tag/2.0.0-preview.5' }
---

## Summary

When MiniExcel reads an `.xlsx`, it trusts the row index in each `<row r="...">` and materialises every row up to that index, including the empty ones in between. The index is parsed straight into an `int` (`int.TryParse`) with no check against the sheet's real content or Excel's own 1,048,576-row limit, so a tiny crafted file can force MiniExcel to emit up to ~2.1 billion row objects. A high column in the sheet `<dimension>` compounds it, widening every synthesised row to as many as 16,384 empty cells. Reading an untrusted spreadsheet through the documented `MiniExcel.Query` API can hang the process or exhaust memory.

## Proof of concept

Built against MiniExcel 1.46.0 from NuGet. A ~1.6 KB `.xlsx` whose single data row carries a large `r` attribute:

```xml
<sheetData>
  <row r="2000000000"><c r="A2000000000" t="str"><v>x</v></c></row>
</sheetData>
```

Enumerating it with the documented reader:

```csharp
using MiniExcelLibs;
foreach (var row in MiniExcel.Query("evil.xlsx"))
{
    // never returns in reasonable time
}
```

Measured, same 1.6 KB file each time (default configuration):

- `r="1"` (control): 1 row, 77 ms
- `r="1000000"`: 1,000,000 rows, 956 ms
- `r="5000000"`: 5,000,000 rows, 2,702 ms (linear in `r`)
- `r="2000000000"`: still running at a 3,000,000-row cap after 1.6 s, unbounded
- `MiniExcel.Query(...).ToList()` with `r="500000"`: 500,000 rows, 381 MB allocated

The generator emits the phantom rows in `InternalQueryRange` / `QueryRow` (the empty-row fill loop), taking the bound from the parsed `r` attribute, which is never capped against the sheet's contents or the format's row limit.

## Impact

An attacker who can get an application to open an `.xlsx` they supply - a common operation for an import library - can drive the reader into a multi-minute CPU spin, and, when the result is buffered (for example `Query<T>().ToList()`, the pattern in the project's own examples), into hundreds of gigabytes of allocation and an out-of-memory crash. The amplification is roughly 250,000x by the memory measurement above and larger at the maximum index. One unauthenticated request with a small attachment is enough.

## Caveat

This is an availability issue only; it does not affect confidentiality or integrity. Setting `OpenXmlConfiguration.IgnoreEmptyRows = true` avoids the empty-row fill and is a usable workaround, but it is not the default.
