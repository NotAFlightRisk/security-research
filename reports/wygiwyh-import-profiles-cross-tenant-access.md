---
title: Cross-tenant access to import profiles and runs
summary: On a shared WYGIWYH instance, any logged-in user can read, change or delete everyone else's import profiles and runs, including their uploaded file names and bits of the files.
ghsa: GHSA-q668-h56g-mfp4
repo: eitchtee/WYGIWYH
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: eitchtee/WYGIWYH, affected: '<= 0.23.3', patched: 0.24.0 }
fixes:
  - https://github.com/eitchtee/WYGIWYH/pull/629
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: eitchtee, role: coordinator }
  - { login: eitchtee, role: remediation_developer }
timeline:
  - { date: 2026-10-18, event: reported }
  - { date: 2026-10-24, event: patched }
  - { date: 2026-10-24, event: released, note: 0.24.0 }
  - { date: 2026-10-24, event: published }
links:
  - { label: 0.24.0 release notes, url: 'https://github.com/eitchtee/WYGIWYH/releases/tag/0.24.0' }
---

## Summary

On a multi-user instance, any authenticated user can read, edit and delete every other user's import profiles and import runs. `ImportProfile` and `ImportRun` have no owner field (`apps/import_app/models.py`), and neither the REST viewsets (`apps/api/views/imports.py:28,63`) nor the web views (`apps/import_app/views.py:46,96,126,145,161,218`) filter by the requesting user, so the whole import subsystem is shared across tenants. It's the same broken object-level authorization class as the already-fixed GHSA-83g9-vjqf-2j5q on transaction rules.

## Proof of concept

Reproduced against the published `eitchtee/wygiwyh:latest` image via the project's docker compose, two ordinary (non-staff) users, each with their own API token.

1. Victim runs a normal import: `POST /api/import/import/` with their token and a file named `victim-amex-statement-2026.csv`, creating import run 1.
2. Attacker, using only their own token, calls `GET /api/import/runs/` and gets back the victim's run: `file_name` `victim-amex-statement-2026.csv` and `logs` holding parsed cell values and the server temp path.
3. Attacker calls `GET /api/import/profiles/` and gets the victim's full `yaml_config`, including its default account name `Victim Private Checking`.

The attacker created no import and has no privilege beyond an ordinary account.

## Impact

The REST read leaks import metadata across tenants: uploaded filenames (often naming the bank or purpose), log fragments of the uploaded file, and the mapping YAML. The same missing check sits on the web management views, so any authenticated user can also edit or delete another user's profile or run. Deleting a profile cascades to every run attached to it (`on_delete=CASCADE`), and editing a shared profile changes the mapping another user's queued import will use. The transaction ledger stays protected by its owner-scoped managers, so this is an honest medium, not full account disclosure. Single-user instances aren't affected.
