---
title: Stored XSS via Redis key names
summary: A Redis key with HTML in its name runs script for whoever opens that Redis in redis-commander, so anyone who can write one key gets the operator's session.
ghsa: GHSA-g77m-rfjj-qpfm
repo: joeferner/redis-commander
severity: critical
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:L
score: 9.6
cwes: [CWE-79]
ecosystem: npm
packages:
  - { name: redis-commander, affected: '<= 0.12.0', patched: 0.12.1 }
fixes:
  - https://github.com/joeferner/redis-commander/commit/15bdb83a46f06e25c3fe57a5678ced8a940fcfb9
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: joeferner, role: remediation_developer }
  - { login: joeferner, role: coordinator }
timeline:
  - { date: 2026-12-10, event: reported }
  - { date: 2026-12-10, event: triaged }
  - { date: 2026-12-10, event: patched }
  - { date: 2026-12-10, event: released, note: 0.12.1 }
  - { date: 2026-12-10, event: published }
links:
  - { label: 0.12.1 release notes, url: 'https://github.com/joeferner/redis-commander/releases/tag/v0.12.1' }
---

## Summary

redis-commander renders Redis key names in its left-hand navigation tree as raw HTML, so a key whose name contains markup runs script in the browser of whoever opens that Redis instance in the UI. The attacker only needs to write a key to a Redis that an operator later browses with redis-commander; no redis-commander account is required. Confirmed on 0.12.0 installed from npm.

## Proof of concept

```
docker network create rc-net
docker run -d --rm --name rc-redis --network rc-net redis:7-alpine
docker exec rc-redis redis-cli SET '<img src=x onerror=alert(document.domain)>' x
docker run -d --rm --network rc-net -p 127.0.0.1:8081:8081 node:22-alpine \
  sh -c 'npm i -g redis-commander@0.12.0 && redis-commander --redis-host rc-redis'
```

Open http://127.0.0.1:8081/ in a browser. The tree auto-opens its root connection on load, fetches the first level of keys, and the injected `onerror` handler runs with no further interaction. The same fires for a key at any depth once the operator expands the folder it sits under.

## Details

The tree is jstree. `getKeysTree` (build/lib/routes/apiv1.js) returns each key as a node `{ text: <key name>, ... }`, where the name is the raw key segment from `getKeyTree` (build/lib/services/keys.js) with no encoding. The client (web/static/scripts/redisCommander.js, the `.jstree({ core: {...} })` init in `loadTree`) passes those nodes straight to jstree without setting `core.force_text`. With `force_text` off, jstree 3.3.17 renders a node label with `node.childNodes[1].innerHTML += obj.text` (jstree.js:2616), so the name is parsed as HTML. The served CSP is `script-src 'self' 'unsafe-inline' 'unsafe-eval'`, which permits the injected inline event handler. Setting `core.force_text: true` on the jstree init confines the label to text and closes this.

Key values are not affected: they render through client-side EJS `<%= %>` and jquery.json-viewer 1.5.0, both of which HTML-escape. Only the tree label takes the raw name.

## Impact

Script runs in the operator's authenticated session on the redis-commander origin, so it can read, modify and delete data across every configured connection and run arbitrary Redis commands through the console. The attacker reaches it by writing a single key, which is the normal situation when redis-commander is pointed at a Redis holding another application's data.
