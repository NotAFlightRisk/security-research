---
title: ReDoS in the references formatter of @conventional-changelog/template
summary: A commit message with a long run of backticks or square brackets takes seconds to format, so one crafted commit can stall changelog generation.
ghsa: GHSA-3f68-rmx2-j4c9
repo: conventional-changelog/conventional-changelog
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L
score: 5.3
cwes: [CWE-1333]
ecosystem: npm
packages:
  - { name: '@conventional-changelog/template', affected: '>= 1.3.0, < 1.4.1', patched: 1.4.1 }
fixes:
  - https://github.com/conventional-changelog/conventional-changelog/pull/1575
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: dangreen, role: remediation_developer }
  - { login: ameennu05-del, role: remediation_reviewer }
timeline:
  - { date: 2026-09-07, event: reported }
  - { date: 2026-11-01, event: patched }
  - { date: 2026-11-01, event: released, note: 1.4.1 }
  - { date: 2026-11-01, event: published }
links:
  - { label: 1.4.1 release notes, url: 'https://github.com/conventional-changelog/conventional-changelog/releases/tag/template-v1.4.1' }
---

## Impact

The references formatter keeps Markdown links, code spans and code blocks as they are, and three of the regular expressions that find them backtracked in quadratic time: on a long run of `[`, on a long run of backticks, and on many code fences without a closing one. A subject or a note of 64 KB took 1.5–3 seconds to format, and the time grows with the square of the length.

The conventional-changelog-angular and conventional-changelog-conventionalcommits presets run the formatter on the subject and the notes of every commit, so changelog generation over commits from outside contributors is affected.

## Patches

Fixed in 1.4.1, where the segments are found in linear time: 1 MB formats in 2–74 ms. The presets accept 1.4.1 in their dependency range, so updating the lockfile is enough.

## Workarounds

Truncate long commit subjects and notes before generating a changelog.

## References

- #1575
