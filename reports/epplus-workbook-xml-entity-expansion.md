---
title: Uncontrolled XML entity expansion when reading untrusted workbooks
summary: A workbook of a few tens of kilobytes can declare nested XML entities that EPPlus expands and keeps, so opening one and reading its links can eat over a gigabyte of memory.
ghsa: GHSA-f4h2-2r6m-w59r
repo: EPPlusSoftware/EPPlus
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H
score: 7.5
cwes: [CWE-776]
ecosystem: nuget
packages:
  - { name: EPPlus, affected: '>= 5.0.0, < 7.0.0' }
  - { name: EPPlus, affected: '>= 7.0.0, <= 7.0.10', patched: 7.0.11 }
  - { name: EPPlus, affected: '>= 7.1.0, <= 7.1.3', patched: 7.1.4 }
  - { name: EPPlus, affected: '>= 7.2.0, <= 7.2.2', patched: 7.2.3 }
  - { name: EPPlus, affected: '>= 7.3.0, <= 7.3.2', patched: 7.3.3 }
  - { name: EPPlus, affected: '>= 7.4.0, <= 7.4.2', patched: 7.4.3 }
  - { name: EPPlus, affected: '>= 7.5.0, <= 7.5.3', patched: 7.5.4 }
  - { name: EPPlus, affected: '>= 7.6.0, <= 7.6.1', patched: 7.6.2 }
  - { name: EPPlus, affected: '>= 7.7.0, <= 7.7.3', patched: 7.7.4 }
  - { name: EPPlus, affected: '>= 8.0.0, <= 8.0.8', patched: 8.0.9 }
  - { name: EPPlus, affected: '>= 8.1.0, <= 8.1.1', patched: 8.1.2 }
  - { name: EPPlus, affected: '>= 8.2.0, <= 8.2.1', patched: 8.2.2 }
  - { name: EPPlus, affected: '>= 8.3.0, <= 8.3.1', patched: 8.3.2 }
  - { name: EPPlus, affected: '>= 8.4.0, <= 8.4.2', patched: 8.4.3 }
  - { name: EPPlus, affected: '>= 8.5.0, <= 8.5.4', patched: 8.5.5 }
  - { name: EPPlus, affected: '>= 8.6.0, <= 8.6.3', patched: 8.6.4 }
  - { name: EPPlus, affected: '>= 8.7.0, <= 8.7.1', patched: 8.7.2 }
fixes:
  - https://github.com/EPPlusSoftware/EPPlus/pull/2583
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: JanKallman, role: coordinator }
  - { login: JanKallman, role: remediation_developer }
  - { login: swmal, role: remediation_reviewer }
timeline:
  - { date: 2026-09-28, event: reported }
  - { date: 2026-09-28, event: triaged }
  - { date: 2026-10-15, event: patched }
  - { date: 2026-10-15, event: released, note: 8.7.2 }
  - { date: 2026-10-15, event: published }
  - { date: 2026-10-16, event: released, note: '7.0.11 to 8.6.4, one for each older minor version' }
links:
  - { label: 7.0.11 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.0.11' }
  - { label: 7.1.4 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.1.4' }
  - { label: 7.2.3 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.2.3' }
  - { label: 7.3.3 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.3.3' }
  - { label: 7.4.3 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.4.3' }
  - { label: 7.5.4 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.5.4' }
  - { label: 7.6.2 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.6.2' }
  - { label: 7.7.4 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v7.7.4' }
  - { label: 8.0.9 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.0.9' }
  - { label: 8.1.2 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.1.2' }
  - { label: 8.2.2 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.2.2' }
  - { label: 8.3.2 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.3.2' }
  - { label: 8.4.3 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.4.3' }
  - { label: 8.5.5 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.5.5' }
  - { label: 8.6.4 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.6.4' }
  - { label: 8.7.2 release notes, url: 'https://github.com/EPPlusSoftware/EPPlus/releases/tag/v8.7.2' }
---

## Summary

Reading the documented `ExcelWorkbook.ExternalLinks` property on a loaded workbook parses each of the workbook's external-link parts (`xl/externalLinks/externalLink*.xml`) with an `XmlTextReader` and, for OLE links, an `XmlDocument.Load`, neither of which disables DTD processing. Most other parts in EPPlus are read through `XmlHelper.LoadXmlSafe`, which sets `DtdProcessing.Prohibit` with the comment "Disable entity parsing (to avoid xmlbombs, External Entity Attacks etc)." The external-link readers skip that helper, so a crafted file can define nested XML entities that expand into memory that EPPlus then retains, one fully-expanded document per link.

The .NET per-document entity limit caps a single part, but the limit is per document and each OLE link is a separate document whose expanded `XmlDocument` is kept alive on the link object. A file with many external OLE links multiplies past the cap: a 23 KB workbook holds 1.4 GB and blocks the calling thread for 13.6 seconds, scaling linearly toward memory exhaustion.

This also breaks the model stated in EPPlus's own "Security considerations when calculating formulas" page: "Loading or opening a workbook does not calculate anything and does not, on its own, trigger resource-intensive work." A host that opens an untrusted workbook and reads `ExternalLinks` (a natural step when deciding whether to reject files that contain external references) does resource-intensive work with no `Calculate()` call and no control that covers it.

## Proof of concept

Each `externalLink*.xml` part is ~500 bytes on disk:

```xml
<?xml version="1.0"?>
<!DOCTYPE externalLink [
  <!ENTITY a "aaaa... 64 a's">
  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
  <!ENTITY d "&c;&c;...">   <!-- 5 levels: &f; expands to 6.4M chars, under the per-doc cap -->
]>
<externalLink xmlns=".../spreadsheetml/2006/main"><oleLink progId="x">&f;</oleLink></externalLink>
```

The workbook declares one `<externalReference>` per part. Against EPPlus 8.7.1 from NuGet on .NET 10:

```csharp
using var pkg = new ExcelPackage(new FileInfo("crafted.xlsx"));
var n = pkg.Workbook.ExternalLinks.Count;   // parses every external-link part
```

Retained heap after this line (`GC.GetTotalMemory(true)`):

```text
10 links   5 KB file   ->   234 MB    2.5 s
30 links  12 KB file   ->   702 MB    6.5 s
60 links  23 KB file   ->  1404 MB   13.6 s
```

## Impact

An attacker who gets an application to open a crafted `.xlsx` and read its external links can exhaust memory and stall the thread. Amplification is about 60,000x (23 KB to 1.4 GB); a ~100 KB file drives the process past several GB. Availability only, no data exposure on the targets I tested (.NET 10, where the default resolver is null).

One thing I haven't checked: on the .NET Framework targets (net462/net35) the same two readers still get a DTD with the default resolver, which historically also resolves external entities. I couldn't run that target here, so treat the external-entity angle as unconfirmed. Either way, most other parts in the package are read through `LoadXmlSafe`, which prohibits DTDs for exactly this reason.

## Other affected parts

Most XML parts in EPPlus are read through an internal helper that prohibits DTDs. The following code paths did not use it:

| Part | Triggered by | Targets | Affected versions |
|---|---|---|---|
| External link parts (`xl/externalLinks/externalLink*.xml`) | `ExcelWorkbook.ExternalLinks`. Also read internally when drawings with OLE objects are loaded, and when formulas, chart series or pivot caches with external references are processed | All | 7.0 - 8.7 (OLE-type links: 8.0 - 8.7) |
| Shared strings | First access to `ExcelPackage.Workbook`, that is, when a workbook is opened | net462, net35 only | 7.1 - 8.7 |
| Digital signature parts | Saving a workbook that contains a digital signature origin, or reading `ExcelWorkbook.DigitalSignatures` | All | 8.0 - 8.7 |
| SVG image detection (content is not retained, lower impact) | Adding an image, or loading a workbook whose drawings contain images of unrecognized content type | All | 7.0 - 8.7 |
| Chart templates (`.crtx`) | `ExcelDrawings.AddChartFromTemplate`, `ExcelChartStyleManager.LoadTemplateStyles` | All | 7.0 - 8.7 |
| Chart style libraries (`.ecs`) | `ExcelChartStyleManager.LoadStyles(Stream/FileInfo/DirectoryInfo)` | All | 7.0 - 8.7 |

For chart style libraries, the content is kept in a static field and is re-parsed every time a default theme is created, so a malicious `.ecs` file affects all packages created afterwards in the same process.

## Patches

DTD processing is now prohibited for all of the parts above. For SVG detection, DTDs are ignored and no resolver is used. Upgrade to the latest patch release of your minor version: 7.0.11, 7.1.4, 7.2.3, 7.3.3, 7.4.3, 7.5.4, 7.6.2, 7.7.4, 8.0.9, 8.1.2, 8.2.2, 8.3.2, 8.4.3, 8.5.5, 8.6.4 or 8.7.2.

Versions before 7.0 are end of life, are affected, and will not be patched. Upgrade to a supported version.

Note on behavior change: SVG files that declare their own entities in a DOCTYPE are no longer recognized as SVG. On net35, SVG files with a DOCTYPE are not recognized.

## Workarounds

Upgrade to a patched version. If that is not possible:

- Reject untrusted workbooks before opening them, for example by checking their XML parts for a `<!DOCTYPE` declaration.
- Do not load `.crtx` or `.ecs` files from untrusted sources.
- Apply size and memory limits when processing untrusted files.
