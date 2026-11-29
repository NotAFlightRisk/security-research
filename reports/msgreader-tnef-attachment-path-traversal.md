---
title: Path traversal via TNEF attachment filenames
summary: A crafted email with a winmail.dat attachment can give its file a name full of ../, so extracting the attachments writes the attacker's file anywhere the process can write.
ghsa: GHSA-2h3h-h357-cg2q
repo: Sicos1977/MSGReader
severity: high
cwes: [CWE-22]
ecosystem: nuget
packages:
  - { name: MsgReader, affected: '<= 6.1.3', patched: '=> 6.1.3' }
fixes:
  - https://github.com/Sicos1977/MSGReader/commit/8b8f58dff844f8bb1f01984dd9e71f62f14541b6
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Sicos1977, role: remediation_developer }
timeline:
  - { date: 2026-10-06, event: reported }
  - { date: 2026-10-08, event: patched }
  - { date: 2026-10-08, event: released, note: 6.1.4 }
  - { date: 2026-10-11, event: published }
links:
  - { label: 6.1.4 release notes, url: 'https://github.com/Sicos1977/MSGReader/releases/tag/6.1.4' }
---

## Summary

`Reader.ExtractToFolder` writes each attachment of a parsed `.msg` or `.eml` email to `outputFolder + attachment.FileName`. For attachments unpacked from an embedded TNEF (`winmail.dat`) part the filename is taken straight from the TNEF stream and never passes through the `RemoveInvalidFileNameChars` sanitiser that normal MAPI and MIME attachment names do. So a crafted email can give a TNEF attachment a filename containing `../` segments and have the extracted file written outside the output folder, with attacker-chosen contents.

## Proof of concept

Reproduced against `MsgReader` 6.1.3 from NuGet on .NET 10.

Build a `winmail.dat` holding one attachment whose legacy TNEF `AttachTitle` attribute (tag `0x00018010`) is the filename `../../../../../../../../../../tmp/MSGREADER_TNEF_PWNED.txt`, with an `AttachData` attribute for the contents. Attach that as `application/ms-tnef; name="winmail.dat"` to an ordinary multipart `.eml`, then:

```csharp
var reader = new MsgReader.Reader();
var files = reader.ExtractToFolder("poc.eml", "/tmp/out");
```

A file appears at `/tmp/MSGREADER_TNEF_PWNED.txt`, well outside `/tmp/out`, holding the attacker's bytes. The returned path list includes it.

`Tnef.Part.ExtractAttachments` sets `FileName` directly from `AttachLongFilename` / `AttachFilename` / `AttachTitle`, and `Outlook.Attachment` and `Mime.MessagePart` both copy it verbatim, unlike their MAPI and MIME constructors which call `RemoveInvalidFileNameChars`. `new FileInfo(outputFolder + name).FullName` then resolves the `../`, and `FileManager.FileExistsMakeNew` doesn't normalise it away. Both `.msg` and `.eml` inputs reach the write.

## Impact

Parsing an untrusted email through the main documented API writes an attacker-controlled file to an arbitrary path. Depending on where the process can write, that means overwriting a config file, planting a web-root script or dropping a cron entry, so it can lead to remote code execution. No non-default options are needed.

Running the TNEF attachment filename through the same `RemoveInvalidFileNameChars` used for the other attachment types fixes it.
