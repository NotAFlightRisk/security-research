---
title: Tar symlink escapes work directory in untar promotion step
summary: Anyone who can edit a Stage can feed Kargo's untar step an archive with a symlink in it and write files anywhere the controller can, even into another project's running Promotion.
ghsa: GHSA-373g-4pf2-fj6m
repo: akuity/kargo
severity: medium
cvss: CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:N/VI:L/VA:L/SC:H/SI:H/SA:H
score: 6.4
cwes: [CWE-22, CWE-59]
ecosystem: self-hosted
packages:
  - { name: ghcr.io/akuity/kargo, affected: '>= v1.6.0', patched: 'v1.8.19, v1.9.15, v1.10.15, v1.11.8, v1.12.4' }
  - { name: ghcr.io/akuity/kargo-charts/kargo, affected: '>= v1.6.0', patched: 'v1.8.19, v1.9.15, v1.10.15, v1.11.8, v1.12.4' }
fixes:
  - https://github.com/akuity/kargo/commit/53812efdab2bd78f20e1dcb9db5e24626be9fb30
  - https://github.com/akuity/kargo/commit/cd6a014e5374e3e0235d84114aef37ff97389f6d
  - https://github.com/akuity/kargo/commit/9a1771faca29085231ce4c3683a89952a14e4217
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: fuskovic, role: remediation_developer }
  - { login: krancour, role: remediation_developer }
  - { login: krancour, role: coordinator }
timeline:
  - { date: 2026-10-07, event: reported }
  - { date: 2026-10-12, event: patched }
  - { date: 2026-10-12, event: released, note: 'v1.12.4, v1.11.8, v1.10.15, v1.9.15 and v1.8.19' }
  - { date: 2026-11-18, event: published }
links:
  - { label: v1.12.4 release notes, url: 'https://github.com/akuity/kargo/releases/tag/v1.12.4' }
  - { label: v1.11.8 release notes, url: 'https://github.com/akuity/kargo/releases/tag/v1.11.8' }
  - { label: v1.10.15 release notes, url: 'https://github.com/akuity/kargo/releases/tag/v1.10.15' }
  - { label: v1.9.15 release notes, url: 'https://github.com/akuity/kargo/releases/tag/v1.9.15' }
  - { label: v1.8.19 release notes, url: 'https://github.com/akuity/kargo/releases/tag/v1.8.19' }
---

## Summary

The `untar` promotion step extracts a user-supplied tar archive, and a crafted symlink entry lets the extraction write files outside the step's work directory. `validRelPath` rejects the literal substring `../` but accepts a bare `..`, so a symlink member whose target is `..` is created inside the output directory, and a later regular-file member written through that symlink escapes it. A project-scoped user who authors a Stage or PromotionTask controls the archive (a prior `http-download` or `git-clone` step fetches it), so this is reachable without cluster-admin rights.

## Proof of concept

An archive with two members, in this order:

```
symlink  a           -> ..
regular  a/pwned.txt    (contents: KARGO-UNTAR-ESCAPE-PoC)
```

Neither name contains the `../` substring, so both pass `validRelPath` (tar_extractor.go:385). The symlink `a` is created with `os.Symlink("..", outPath/a)` (:305). The regular file's lexical containment check `filepath.Rel(outPath, outPath/a/pwned.txt)` returns `a/pwned.txt` with no `..` and passes (:270), then `os.OpenFile(outPath/a/pwned.txt, ...)` (:352, no `O_NOFOLLOW`) follows the on-disk symlink and writes to `outPath/../pwned.txt`, one level above the output directory. Chaining `..` symlinks (`a`->`..`, `a/b`->`..`, ...) climbs further before descending into an attacker-chosen path.

## Impact

A project-scoped user escapes the per-step extraction directory and writes arbitrary files as the controller process, outside the sandbox that every other builtin step enforces through `securejoin.SecureJoin`. The controller runs promotions for every project in one shared work area, so this permits tampering with another project's promotion workspace (manifests that are then committed and pushed to that project's GitOps repository). The extraction also follows the symlink for the file contents, so existing files can be overwritten where the process has write access.

## Mitigating factors

- The attacker must be able to create or update Stages or PromotionTasks in a Project, or control the source of an archive that an existing Stage extracts.
- The flaw permits writes only; the attacker cannot read files or list directories outside their own Promotion's working directory.
- Writing into another Project's Promotion requires read access to that Project's Promotions and a Promotion that is running at the time.
- The controller runs as a non-root user, so root-owned paths in its container are not writable.
- There is no evidence of exploitation in the wild.
