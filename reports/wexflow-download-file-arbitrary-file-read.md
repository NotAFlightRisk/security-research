---
title: Authenticated arbitrary file read via the download-file endpoint
summary: Any logged-in Wexflow user, even one on the Restricted role, can download any file on the server, including the JWT signing key that lets them forge an admin token.
ghsa: GHSA-x7c8-2w57-prc2
cve: CVE-2026-132268
repo: aelassas/wexflow
severity: high
cwes: [CWE-22, CWE-862]
ecosystem: self-hosted
packages:
  - { name: aelassas/wexflow, affected: '<= 10.2', patched: '10.3' }
fixes:
  - https://github.com/aelassas/wexflow/commit/709aa9fd562cceb9ebe076e90f4c8c9630a803f4
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: aelassas, role: remediation_developer }
timeline:
  - { date: 2026-11-14, event: reported }
  - { date: 2026-11-15, event: patched }
  - { date: 2026-11-15, event: released, note: '10.3' }
  - { date: 2026-11-15, event: published }
links:
  - { label: 10.3 release notes, url: 'https://github.com/aelassas/wexflow/releases/tag/v10.3' }
---

## Summary

The `GET /api/v1/download-file` endpoint streams the file named by its `p` query parameter with no authorization check and no path restriction. Any authenticated user, including the low-privilege Restricted role, can read any file the service account can reach. Reading the server's `appsettings.json` (which holds the JWT signing key and SMTP credentials) or the user database (password hashes) lets a restricted operator take over the administrator account.

## Details

The handler in `Wexflow.Server/WexflowService.cs` reads `context.Request.Query["p"]` and passes it straight to `context.Response.SendFileAsync(path)`, with no containment to a base directory and no `UserProfile` check. The JWT middleware only confirms the bearer token is valid, so every role reaches the endpoint. The sibling `delete-temp-version-file` in the same file shows the intended guard: it requires the Administrator role and rejects any path outside the records temp folder. `download-file` has neither.

## Proof of concept

As any logged-in account, including a Restricted user who is only meant to run assigned workflows:

```
curl -s "http://<host>/api/v1/download-file?p=/opt/wexflow/appsettings.json" -H "Authorization: Bearer <token>"
```

returns the file verbatim, including `JwtSecret`. The same request works for `/etc/passwd`, the SQLite user database, SSL private keys or any other file on the host.

## Impact

A Restricted or Administrator account can read the JWT signing key and forge a SuperAdministrator token, or read the user database and crack the admin password hash, and in either case gain full control. Wexflow then lets an administrator author a Script or ProcessLauncher task, so the file read leads to code execution on the host.
