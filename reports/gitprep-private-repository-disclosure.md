---
title: Private repositories disclosed via network graph, compare and search
summary: Anyone can read a private repository's commit history through another repository's network graph, and find private repositories by searching, without logging in.
ghsa: GHSA-668f-rff2-r3j9
repo: yuki-kimoto/gitprep
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: yuki-kimoto/gitprep, affected: '<= 2.6.2' }
fixes:
  - https://github.com/yuki-kimoto/gitprep/commit/62b98a160839be99cd82deefc502d5a24fe15b9a
  - https://github.com/yuki-kimoto/gitprep/commit/1688e4d139ba8cb462996f8af121381fd585813f
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: yuki-kimoto, role: coordinator }
  - { login: monnerat, role: remediation_developer }
  - { login: yuki-kimoto, role: remediation_reviewer }
timeline:
  - { date: 2026-11-22, event: reported }
  - { date: 2026-11-23, event: triaged }
  - { date: 2026-12-03, event: patched, note: on master }
  - { date: 2026-12-03, event: published }
---

## Summary

gitprep checks a repository's `private` flag only for the repository named in the URL path, so three views that go on to read a *different* repository return private data to people who cannot access it. Under the default configuration (`hide_from_public` off) the network graph and search are reachable without logging in, so an anonymous visitor can read the commit history of any private repository and enumerate private repositories by name.

## Proof of concept

As an anonymous visitor, with `owner/public-repo` being any existing public repository and `victim/private-repo` the target:

```
GET /owner/public-repo/network/graph/master...victim/private-repo/master
```

The route's access gate (`lib/Gitprep.pm:600-630`) only checks `owner/public-repo`, which is public, so the request passes. `templates/network/graph.html.ep` then splits the `rev2_abs` path segment into `victim/private-repo/master` (line 12) and calls `get_commits` on it (lines 16-17). `get_commits` runs `git rev-list` against the private repository on disk with no access check (`lib/Gitprep/Git.pm:1406`), and the page renders each of the private repository's commit IDs, subject lines, and dates (`graph.html.ep:34-37` and `82`).

## Details

The private-repository check lives in one place: the `under` gate wrapping the `/:user/:project` routes (`lib/Gitprep.pm:600-630`). It builds the repository from the URL path, reads the `private` column for that path via `is_private_project` (`lib/Gitprep/Manager.pm:328`), and for a private repository renders the "private" page unless `can_access_private_project` passes. Every view under the gate is therefore protected for the repository in the URL, but not for any other repository it then reads. The git helpers (`get_commits`, `branches`, `get_commit`) are thin `git` wrappers with no permission logic, so access control is entirely the gate's job.

Three views read a second repository resolved from request input:

- Network graph (`templates/network/graph.html.ep:11-17`): the `rev2_abs` path segment is parsed into user/project/branch and passed straight to `get_commits`, exposing the second repository's commit IDs, subjects and dates. Reachable anonymously; needs only the victim's username, the private project name, and a branch (defaults `master`/`main`).
- Compare (`templates/compare.html.ep`): the `rev2` parameter (`user:project:branch`) resolves a target repository whose commits and full file-level diffs are then rendered via `prepare_merge`/`forward_commits`. This additionally discloses file contents, but requires the base and target to share history (a common ancestor), which holds for a private fork of a public project.
- Search (`templates/auto/_search.html.ep:38-49`): the repository search selects from the `project` table with no `private = 0` filter, so private repositories appear in results with their owner, name, description and latest commit. Reachable anonymously.

## Impact

Under the default configuration any unauthenticated visitor can read the commit history (IDs, subject lines, dates) of an arbitrary private repository through the network graph, and enumerate private repositories with their descriptions and latest commit through search. Where a private repository shares history with a public one, the compare view also discloses its file-level diffs. Commit subjects and diffs routinely carry code, secrets and roadmap detail that the `private` flag is meant to protect.
