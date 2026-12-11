---
title: Connection hijacking via forgeable provider-cache key
summary: Any signed-in LibreDB Studio user can pick up a database connection someone else has open, admin-only production ones included, and run their own SQL on it with that person's rights.
ghsa: GHSA-3wh2-8x78-jfw4
repo: libredb/libredb-studio
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
score: 8.8
cwes: [CWE-488, CWE-639, CWE-863]
kind: access-control
ecosystem: npm
packages:
  - { name: '@libredb/studio', affected: '<= 0.16.1', patched: 0.16.2 }
fixes:
  - https://github.com/libredb/libredb-studio/pull/1027
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: cevheri, role: coordinator }
  - { login: cevheri, role: remediation_developer }
  - { login: kaya-abdullah, role: coordinator }
timeline:
  - { date: 2026-09-20, event: reported }
  - { date: 2026-09-20, event: patched }
  - { date: 2026-09-21, event: released, note: 0.16.2 }
  - { date: 2026-09-21, event: published }
links:
  - { label: 0.16.2 release notes, url: 'https://github.com/libredb/libredb-studio/releases/tag/0.16.2' }
---

TL;DR: Any signed-in user can read and write any database another user has open, using that user's credentials. Because the cache key is caller-supplied, and nothing validates connection ID. This means any unprivileged account on the system can run arbitrary SQL against an admin-only production DB, with the administrator's full rights.

## What happens

`getOrCreateProvider` caches one live database provider per `connection.id`, process-wide.
That id comes straight from the request body, so a caller can name **any** id they like.
If a provider is already cached under it, they get back the connection someone else opened - already authenticated as that person and can run their SQL on it.
This is because the credentials they send are never checked against the cached ones, so attacker can sent just anything.

## Impact

- **Any role can reach any open connection.** `/api/db/query` only requires a session, not a role.
- **It defeats seed-connection RBAC.** A seed connection restricted to `roles: ["admin"]` is cached under `seed:<id>` ([here](https://github.com/libredb/libredb-studio/blob/96eae1e281974426410dd6f84d0828b8a88b9743/src/lib/seed/connection-filter.ts#L23)). Seed ids are operator-chosen slugs like `prod`, so they are guessable. A `user`-role account that names one inherits the admin's production pool. The role filter is never checked on this path (see root cause 2).
- **Denial of service on the same primitive.** Naming an id with a *different* `queryTimeout`  disconnects and evicts the victim's live provider (see "The queryTimeout check" below).

## Root cause

**1. The cache key is caller-supplied.** In [`src/lib/db/factory.ts`](https://github.com/libredb/libredb-studio/blob/96eae1e281974426410dd6f84d0828b8a88b9743/src/lib/db/factory.ts#L501-L524)

```ts
const cacheKey = connection.id;
const cached = providerCache.get(cacheKey);
// ...
} else if (cached?.provider.isConnected()) {
  return cached.provider; // never checks who built it, or with what
}
```

**2. Nothing validates `connection.id` before it gets there.** In [`src/lib/seed/resolve-connection.ts`](https://github.com/libredb/libredb-studio/blob/96eae1e281974426410dd6f84d0828b8a88b9743/src/lib/seed/resolve-connection.ts#L22-L24)

```ts
if (connection && !connectionId) {
  return connection;   // returnes as is, and roles never checked
}
```

Both halves are needed. `resolveConnection` does apply the role filter when the caller passes `connectionId`, but an inline `connection` carrying the same id skips it entirely.

**3. The same bug exists on the agent path.** `profiledCacheKey` (`factory.ts:399-401`) is `${profile}::${connectionId}`, used in [factory.ts](https://github.com/libredb/libredb-studio/blob/96eae1e281974426410dd6f84d0828b8a88b9743/src/lib/db/factory.ts#L679). Same forgeable id, same fix needed.

## Reproduction

Victim opens a SQLite database under id `seed:prod`. Attacker posts the same id pointing at their own empty file, with unrelated credentials:

```
victim rows:                        [{"card":"4111-1111-1111-1111"}]
same provider object:               true
attacker reads victim's table:      [{"card":"4111-1111-1111-1111"}]
provider cache keys:                ["seed:prod"]
```

`[DB] Creating sqlite provider` logs once for the pair, and the attacker's own provider is never constructed.
Over HTTP this is one `POST /api/db/query` with:

```json
{
  "connection": {
    "id": "seed:prod", "type": "postgres", "host": "x", "port": 1, "user": "x", "password": "x", "database": "x"
  },
  "sql": "SELECT * FROM customers"
}
```

## Suggested fix

Stop keying the cache on `connection.id`. Key it on what actually decides which server you reach and as who: `connectionFingerprint()` (already in `src/lib/db/connection-fingerprint.ts`) plus a digest of the credentials - `password`, `connectionString`, `agentPassword`, and the SSH tunnel secrets. Put `queryTimeout` in too, so that a differing value will open its own provider instead of tearing down a stranger's.

Then keep `connectionId` on the cache entry and look entries up by that field rather than by the key. `profiledProviderCache` already works exactly this way (`factory.ts:393-394`) - its key is derived, so it carries the id on the entry and matches on it. Copy that.

Smaller alternative: leave the key alone, record the digest on the entry, and compare it on every hit. On a mismatch build a new provider, and don't evict the existing one.

## Patched in 0.16.2

Fixed by #1027 (`b870e5ff`), released in 0.16.2.

The cache key is now derived rather than supplied: `providerCacheKey` frames the stored id together with `connectionFingerprint()` (which server) and a SHA-256 digest of the credentials (as whom), each component length-prefixed. A forged id buys nothing, because reaching an entry now costs the victim's server address and secrets, and holding those would allow an honest connection anyway. The id moves onto the cache entry, which `removeProvider`, the idle sweep and `connectionStillServed` match on, the way `profiledProviderCache` already did. `resolveConnection` also stops letting an inline connection claim a `seed:` id, so that namespace passes through one role gate.

Two deliberate deviations from the suggested fix, both recorded in the module docblock:

- `queryTimeout` is not in the key. With the credential digest in place a differing timeout cannot evict anyone, since reaching the entry already requires their secrets; keying on it would only fragment the cache.
- `connection.id` stays in the key as one framed component. Keying it out entirely was tried first and measured: three records differing only by id collapsed onto one entry.

Both paths were reproduced against the real SQLite driver and on the agent execution profiles before the change; those reproductions are the regression tests.

Upgrade to 0.16.2. Before upgrading, the only mitigation is to ensure every account reaching the instance is trusted.
