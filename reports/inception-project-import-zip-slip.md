---
title: Zip Slip arbitrary file write in project import
summary: Any user allowed to import projects can upload an archive that writes files anywhere the INCEpTION server can, which is a short step to running code on it.
ghsa: GHSA-g7rh-fvvq-cx94
repo: eclipse-inception/inception
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
score: 8.8
cwes: [CWE-22, CWE-23]
ecosystem: self-hosted
packages:
  - { name: INCEpTION, affected: '<= 42.1', patched: '42.2' }
fixes:
  - https://github.com/eclipse-inception/inception/commit/b6d16ff930759b7e841de6e9770c0169fbcfeacf
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: reckart, role: remediation_developer }
  - { login: reckart, role: coordinator }
timeline:
  - { date: 2026-10-22, event: reported }
  - { date: 2026-10-24, event: triaged }
  - { date: 2026-10-25, event: patched }
  - { date: 2026-10-27, event: released, note: '42.2' }
  - { date: 2026-11-05, event: published }
links:
  - { label: 42.2 release notes, url: 'https://github.com/eclipse-inception/inception/releases/tag/inception-42.2' }
---

## Summary

Importing a project archive writes META-INF entries to disk using the raw ZIP entry name, so a crafted entry escapes the project directory and lands anywhere the INCEpTION process can write. Any user who can import a project (the `PROJECT_CREATOR` role, or an admin restoring an archive) can trigger it, and overwriting a config file or dropping an executable turns that write into remote code execution.

## Proof of concept

`ProjectMetaInfExporter.importData` copies every `META-INF/` entry of an uploaded archive to disk. It builds the destination directory from the raw entry name with `FilenameUtils.getPath(entry.getName().replace("META-INF/", ""))`, which keeps `..` segments, and the only guard is `entryName.startsWith("META-INF/")`. The base folder is `<repository>/project/<id>/META-INF`, so an entry named `META-INF/../../../pwned.txt` resolves three levels up to `<repository>/pwned.txt`, and more `../` reaches any writable path.

To reproduce: build a project archive (any `exportedproject*.json` passes the archive check), add one entry named `META-INF/../../../pwned.txt`, then import it as a `PROJECT_CREATOR` user (Projects --> Import) or via the AERO project import API. The file is written outside the project's META-INF folder.

## Impact

The write reaches anywhere the INCEpTION service account can: application config, an SSH `authorized_keys`, or a scheduled-task path, so it's a realistic route to code execution. Importing and restoring project archives, including ones exported from another instance, is a standard feature. `ZipUtils.openResourceStream` already rejects entry names containing `..`, so the missing check here is an oversight rather than intended behaviour.
