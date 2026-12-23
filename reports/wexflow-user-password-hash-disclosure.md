---
title: Any authenticated user reads any account's password hash
summary: Any logged-in Wexflow user, even one on the Restricted role, can get the password hash and email of every other account, and that includes the super admin's.
ghsa: GHSA-chvj-9vq7-fv5v
repo: aelassas/wexflow
severity: medium
cwes: [CWE-522, CWE-639]
ecosystem: self-hosted
packages:
  - { name: aelassas/wexflow, affected: '<= 10.6', patched: '10.7' }
fixes:
  - https://github.com/aelassas/wexflow/commit/492f713c9591dc32f61835c44de519184e9f6918
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: aelassas, role: remediation_developer }
  - { login: aelassas, role: coordinator }
timeline:
  - { date: 2026-12-18, event: reported }
  - { date: 2026-12-18, event: patched }
  - { date: 2026-12-18, event: released, note: '10.7' }
  - { date: 2026-12-18, event: published }
links:
  - { label: 10.7 release notes, url: 'https://github.com/aelassas/wexflow/releases/tag/v10.7' }
---

## Summary

`GET /api/v1/user?username=<name>` returns the full user record for any username passed in the query string, including the account's stored password hash, email and role. The handler (`Wexflow.Server/WexflowService.cs`, `GetUser`) only checks that the *caller* is a logged-in user; it never checks the caller's role and never compares the requested username to the caller. So any authenticated user, including the lowest-privilege Restricted role, can read every other account's password hash and email by name, the SuperAdministrator included.

## Proof of concept

As any authenticated account (a Restricted user is enough), send the request with your own token:

```
GET /api/v1/user?username=admin
Authorization: Bearer <your-jwt>
```

The response is the `admin` record:

```json
{"Id":"...","Username":"admin","Password":"<PBKDF2 hash>","UserProfile":0,"Email":"admin@example.com","CreatedOn":"...","ModifiedOn":"..."}
```

`Password` is the live credential hash that login verifies against (`PasswordHasher.VerifyPassword(password, user.Password)`).

## Details

In `GetUser` the only guard is that the caller exists:

```csharp
var qusername = context.User.Identity?.Name;           // the caller
var username  = context.Request.Query["username"];     // attacker-chosen
var othuser   = WexflowServer.WexflowEngine.GetUser(qusername);
if (othuser != null) {                                 // caller is logged in - that is all
    var user = WexflowServer.WexflowEngine.GetUser(username);
    ... Password = user.Password ...                   // any account's hash
}
```

The sibling endpoints in the same cluster show the intended scoping: `validate-user` returns the same record only for the caller's own account (`string.Equals(identity.Name, username)`), and `search-users`, `search-admins` and `non-restricted-users` all gate the record behind `UserProfile == SuperAdministrator || Administrator`. `user` has neither the self-scope nor the admin check. The JWT middleware (`Startup.cs`) admits any valid token for this route; it enforces authentication, not role.

## Impact

Every account's password hash, email address and role are exposed to any authenticated user. The hashes are PBKDF2-HMAC-SHA256, so this is offline cracking rather than an instant takeover, but it hands a Restricted user the SuperAdministrator's hash and email; a weak admin password then leads to full account takeover. Email addresses are exposed as a secondary leak.

## Patches

Fixed in 10.7. The endpoint now only answers for your own account, or for any account if you're an administrator, and it never returns the password hash.
