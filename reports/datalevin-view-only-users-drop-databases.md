---
title: Missing authorization lets view-only users alter and drop databases
summary: A user with view-only access to a database on a Datalevin server can still drop or empty its sub-databases and rewrite its schema, as seven write handlers skip the check.
ghsa: GHSA-vqvf-xm56-4q6h
repo: datalevin/datalevin
severity: medium
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: datalevin/datalevin, affected: '<= 1.2.11', patched: 1.2.12 }
fixes:
  - https://github.com/datalevin/datalevin/commit/f7238d5011c9bcaa108579aa2db757c641f55cb4
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: huahaiy, role: remediation_developer }
  - { login: huahaiy, role: coordinator }
timeline:
  - { date: 2026-11-23, event: reported }
  - { date: 2026-11-30, event: triaged }
  - { date: 2026-11-30, event: patched }
  - { date: 2026-12-10, event: released, note: 1.2.12 }
  - { date: 2026-12-10, event: published }
links:
  - { label: 1.2.12 release notes, url: 'https://github.com/datalevin/datalevin/releases/tag/1.2.12' }
---

## Summary

In server (client/server) mode, several write handlers resolve the target store but never check the `::alter` permission, so a client granted only `::view` on a database can destroy its sub-databases, mutate its Datalog schema, and change its durability flags. The affected handlers are `drop-dbi`, `clear-dbi`, `open-dbi`, `del-attr`, `rename-attr`, `swap-attr` and `set-env-flags` (`src/datalevin/server/handlers.clj`). Their sibling write handlers (`transact-kv`, `update-kv`, `set-schema`, `load-datoms`, `register-type`, ...) all call `db-alter-permission!`; these do not, so the permission split that `::view` and `::alter` are meant to create does not hold.

## Details

`db-alter-permission!` (`handlers.clj:697`) wraps `with-permission!` with the `alter-act` action, and the guarded write handlers call it before doing their work. The affected handlers skip it:

- `drop-dbi` (`handlers.clj:2142`) and `clear-dbi` (`handlers.clj:2876`) take the store from `kv-store` and call `(i/drop-dbi kv dbi)` / `(i/clear-dbi store dbi)`, destroying or emptying a whole KV sub-database.
- `open-dbi` (`handlers.clj:1972`) creates a sub-database the same way.
- `del-attr`, `rename-attr`, `swap-attr` and `set-env-flags` are registered through `normal-dt-handler` / `normal-kv-handler` with `direct-write? = true` (`handlers.clj:3159-3172`). That factory (`handlers.clj:594,622`) routes the write through a transaction slot but adds no permission check. `swap-attr` also runs a client-supplied function over the attribute.

`kv-store` (`handlers.clj:323`) resolves the store from the client's own open set, which `open-server-store` populates after checking only `::view` for an existing database (`server.clj:1663`). Message dispatch (`src/datalevin/server/dispatch.clj`) performs no authorization of its own (every permission check lives in the individual handler), so a handler that omits the check has no backstop. The permission model derives `alter` from `view` (`auth.clj:78`), so a `::view`-only grant never satisfies `::alter`.

## Proof of concept

With a standard server-mode RBAC setup where an administrator has granted a user only `::view` on a database `mydb`:

1. Connect as that view-only user and open the database. `open-kv`/`open-server-store` checks `::view`, which the user holds, and adds the store to the user's open set.
2. Send `drop-dbi` with args `["mydb" "somedbi"]`. Dispatch routes it straight to the `drop-dbi` handler; the handler takes the store from `kv-store` (open-set lookup, view level) and calls `(i/drop-dbi kv "somedbi")`.
3. The sub-database `somedbi` and all of its data are destroyed. No `::alter` check runs at any point.

`clear-dbi`, `open-dbi`, `del-attr`, `rename-attr`, `swap-attr` and `set-env-flags` are reachable the same way. The only difference between the guarded `transact-kv` and the unguarded `drop-dbi` is the missing `db-alter-permission!` wrapper.

## Impact

A user intended to have read-only (`::view`) access to a database can irreversibly destroy its data (`drop-dbi`, `clear-dbi`), create sub-databases, rewrite its Datalog schema (`del-attr`, `rename-attr`, `swap-attr`), and weaken its durability settings (`set-env-flags`). This is an authorization bypass: the `::view` / `::alter` split that server-mode RBAC exists to enforce is not applied on these handlers.
