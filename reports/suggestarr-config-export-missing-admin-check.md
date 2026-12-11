---
title: Admin config export readable by any authenticated user
summary: Any logged-in SuggestArr user, not just an admin, can read the server's config, with its internal service URLs, database settings, Seer admin username and auth settings.
ghsa: GHSA-f2r6-9fm5-8743
repo: giuseppe99barchetta/SuggestArr
severity: medium
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: giuseppe99barchetta/SuggestArr, affected: '<= 3.1.0', patched: 3.2.0 }
fixes:
  - https://github.com/giuseppe99barchetta/SuggestArr/commit/aeea30a8fa13a215dcf83abb756666bb8b1ebc00
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: giuseppe99barchetta, role: remediation_developer }
timeline:
  - { date: 2026-10-27, event: reported }
  - { date: 2026-10-27, event: triaged }
  - { date: 2026-10-27, event: patched }
  - { date: 2026-10-27, event: released, note: 3.2.0 }
  - { date: 2026-10-27, event: published }
links:
  - { label: 3.2.0 release notes, url: 'https://github.com/giuseppe99barchetta/SuggestArr/releases/tag/v3.2.0' }
---

## Summary

The admin config-export endpoint has no role check, so any authenticated non-admin user can read the server configuration: internal Plex/Jellyfin/Seer URLs, database connection parameters, the auth mode and trusted-proxy settings, the Seer admin username, and every automation setting. Secret values are redacted, the rest isn't.

## Proof of concept

`GET /api/admin/export-config` has no `@require_role('admin')` (blueprints/admin/routes.py:84), unlike its neighbour `POST /api/admin/import-config` (:121) and every other admin read (`/api/config/export`, `/api/config/fetch`, `/api/config/sections`, `/api/users`). The global `enforce_authentication` hook only requires a valid JWT, not a role (auth/middleware.py:531-545), and the handler's one admin check only fires for `include_secrets=true`, so the default request goes through for any logged-in account.

Reproduced on the v3.1.0 image with default `AUTH_MODE=enabled`: create an ordinary `user` account, log in, then `GET /api/admin/export-config` with that token returns HTTP 200 and the full config. The same token gets 403 on the properly gated `GET /api/config/export`, and an unauthenticated request gets 401.

The response includes `DB_TYPE/DB_HOST/DB_PORT/DB_USER/DB_NAME`, the configured Plex/Jellyfin/Seer URLs and `SEER_USER_NAME`, Trakt/Plex client IDs, library IDs, and `AUTH_MODE`/`AUTH_TRUSTED_CIDRS`/`AUTH_TRUSTED_HEADER`; only values whose key contains token, api_key, password or secret are masked.

`GET /api/logs` (blueprints/logs/routes.py:13) has the same missing check and hands the application log (usernames, source IPs, admin actions) to any user.

## Impact

A low-privilege account, the kind an admin creates for a household member, can map the server's internal services and database, read the Seer admin username, and see the exact auth-mode and trusted-proxy settings an attacker would aim at. Adding `@require_role('admin')` to both handlers, as the sibling endpoints already have, closes it.
