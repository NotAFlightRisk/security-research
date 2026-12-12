---
title: OAuth authorization URL parameter injection in OAuthHelper.constructURL
summary: A value an app passes to Oceanic's OAuth URL builder can add parameters of its own, like prompt=none or Administrator permissions, to the authorisation link its users are sent to.
ghsa: GHSA-fgpj-h452-v38f
repo: OceanicJS/Oceanic
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N
score: 5.4
cwes: [CWE-88]
kind: bug
ecosystem: npm
packages:
  - { name: oceanic.js, affected: '<= 1.15.0', patched: 1.16.0 }
fixes:
  - https://github.com/OceanicJS/Oceanic/commit/c91d93b7e52c36482a717deee8cf2632e6cd3a00
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: DonovanDMC, role: remediation_developer }
  - { login: DonovanDMC, role: coordinator }
timeline:
  - { date: 2026-11-27, event: reported }
  - { date: 2026-12-06, event: patched }
  - { date: 2026-12-06, event: released, note: 1.16.0 }
  - { date: 2026-12-06, event: published }
links:
  - { label: 1.16.0 release notes, url: 'https://github.com/OceanicJS/Oceanic/releases/tag/v1.16.0' }
---

## Summary

`OAuthHelper.constructURL` builds the Discord authorization URL by concatenating its option values straight into the query string with no URL-encoding (`lib/rest/OAuthHelper.ts`), so any option carrying an attacker-influenced value injects extra OAuth parameters. The realistic vector is `state`: applications routinely fold a user-supplied value (a return path, a linked-account id) into it, and a value containing `&`/`=` adds parameters the application never set. This is the same unencoded-input-in-a-URL weakness as GHSA-5h5v-hw44-f6gg, whose fix added the `encode` tag to the REST route layer but left `constructURL` doing no encoding at all.

## Proof of concept

Against the published `oceanic.js@1.15.0`:

```js
const { OAuthHelper } = require("oceanic.js");
OAuthHelper.constructURL({
  clientID: "111111111111111111",
  scopes: ["identify"],
  redirectURI: "https://app.example.com/callback",
  state: "csrf-abc&prompt=none&permissions=8&redirect_uri=https://attacker.example/cb&client_id=222222222222222222",
});
```

The returned URL carries the app's intended parameters followed by the injected `prompt=none`, `permissions=8`, and a second `redirect_uri` and `client_id`.

## Impact

An attacker who controls part of `state` (or `redirectURI`/`scopes`) injects OAuth parameters into the authorization URL the application serves to its users. Parameters the application omitted are honored directly: `prompt=none` suppresses the consent screen, and `permissions` on a bot-authorization URL requests elevated access such as Administrator. Duplicate `scope`, `redirect_uri` and `client_id` parameters are injected too; their effect depends on how the authorization server resolves repeated parameters. Discord validates `redirect_uri` against the registered set, so this is parameter injection and consent manipulation rather than an arbitrary open redirect.

## Workaround

Treat `state` as opaque and `encodeURIComponent` any option value before passing it to `constructURL`.
