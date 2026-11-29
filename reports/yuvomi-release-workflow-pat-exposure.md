---
title: Release workflow runs third-party code with a repo-scoped PAT
summary: A compromise of Umbrel's app catalog, or any npm package it pulls in, could steal a token with write access to Yuvomi's repo and ship a signed image to auto-updating installs.
ghsa: GHSA-j644-6h72-8x4q
repo: ulsklyc/yuvomi
severity: high
cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N
score: 7.4
cwes: [CWE-250, CWE-829]
ecosystem: self-hosted
packages:
  - { name: yuvomi, affected: '>= 2.6.1, < 2.89.1', patched: 2.89.1 }
fixes:
  - https://github.com/ulsklyc/yuvomi/pull/2710
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: ulsklyc, role: remediation_developer }
timeline:
  - { date: 2026-11-06, event: reported }
  - { date: 2026-11-12, event: patched }
  - { date: 2026-11-12, event: released, note: 2.89.1 }
  - { date: 2026-11-12, event: published }
links:
  - { label: 2.89.1 release notes, url: 'https://github.com/ulsklyc/yuvomi/releases/tag/v2.89.1' }
---

## Summary

The `Umbrel Catalog Publish` workflow (`.github/workflows/umbrel-publish.yml`) runs on every published release. Its "Open / update PR on getumbrel/umbrel-apps" step places `UMBREL_FORK_TOKEN` in the step environment (`GH_TOKEN`) and embeds it in a git clone URL, and in that same step it checks out `getumbrel/umbrel-apps` at its moving `master`, runs `npm install` there with lifecycle scripts enabled, and executes that repo's `.tools/lint-apps.mjs`. The workflow header documents `UMBREL_FORK_TOKEN` as a classic PAT with `repo` scope. Any code in `umbrel-apps`, in one of its npm dependencies, or in a dependency install script can read that token from the environment or from `.git/config`, so a compromise of any of them hands an attacker a credential that can write to every repository the token owner can reach, Yuvomi included.

## Proof of concept

The step shares one security context, and the token outlives the trusted part of it.

- The checkout is `getumbrel/umbrel-apps` at `upstream/master`, fetched without pinning (L269-270). The executed code is whatever that branch and its dependency tree hold at run time.
- `npm install --no-audit --no-fund` (L400) runs with lifecycle scripts enabled, so install scripts from the dependency tree execute on the runner.
- `node .tools/lint-apps.mjs` (L402) is itself code from that moving checkout and imports the installed packages.
- Throughout, `GH_TOKEN` is set from `UMBREL_FORK_TOKEN` (L235) and the token is also written into `fork/.git/config` as the `origin` URL (L266). `process.env.GH_TOKEN` or `git remote get-url origin` reads it, and an outbound request exfiltrates it; GitHub's log masking does not stop network egress.

With the token, an attacker pushes a `v*` tag to the Yuvomi repository. `docker-publish.yml` triggers on `push: tags: ['v*']`, builds the image, applies the `latest` tag (L79), keyless-signs it with cosign (L134), and pushes to ghcr. The result is a validly signed image under the repository's own identity.

## Impact

A classic PAT with `repo` scope is not limited to the Umbrel fork; it carries write access across the token owner's repositories. A single compromised dependency in the catalog repo's tree therefore has write access to the Yuvomi source and release path. The signed-`latest` chain above then ships a malicious image to every auto-updating install, with a signature that proves only that this workflow built the digest, not that the tag was an intended release.

Suggested fix: validate the catalog in a separate job that holds no secret, pinned to a commit and installed with `npm ci --ignore-scripts`, and replace the classic PAT with a fine-grained token limited to the fork.

## Patches

Fixed in 2.89.1 (#2710). The workflow now has three jobs. `prepare` edits the catalog files as text and runs nothing from the catalog. `lint` runs the catalog's linter with no secret and no rights and installs with `npm ci --ignore-scripts`. Only `publish` holds the fork token; it runs no npm, no node and nothing from the catalog, and checks the edited files against a checksum from `prepare` before the token is used.

This concerns the release path of the repository, not a running installation: nothing needs to be done on an instance. A fine-grained token cannot open a pull request in a public repository its owner is not a member of, so the token stays a classic one and is being narrowed to `public_repo`.

## Workarounds

None needed for an installation.
