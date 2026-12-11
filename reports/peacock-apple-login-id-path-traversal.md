---
title: Path traversal via unvalidated Apple login id
summary: Put ../ in the Apple login id and anyone, signed in or not, can read any .json file the Peacock server can reach, other players' profiles included.
ghsa: GHSA-wfcf-8p9m-rqjw
repo: thepeacockproject/Peacock
severity: high
cwes: [CWE-22, CWE-73]
ecosystem: self-hosted
packages:
  - { name: thepeacockproject/Peacock, affected: '<= 8.10.1', patched: 8.10.2 }
fixes:
  - https://github.com/thepeacockproject/Peacock/commit/006607484d005ae2692e2bea2abf5e7e93e2c944
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: RDIL, role: remediation_developer }
timeline:
  - { date: 2026-11-04, event: reported }
  - { date: 2026-11-04, event: triaged }
  - { date: 2026-11-07, event: patched }
  - { date: 2026-11-07, event: released, note: 8.10.2 }
  - { date: 2026-11-07, event: published }
links:
  - { label: 8.10.2 release notes, url: 'https://github.com/thepeacockproject/Peacock/releases/tag/v8.10.2' }
---

## Summary

The `/oauth/token` endpoint validates the external user id for Steam and Epic logins but not for Apple, and that id is used to build a filesystem path. An unauthenticated request with `grant_type=external_apple` and an `apple_userid` containing `../` reads or creates `.json` files outside the intended `userdata/appleids/` directory, and the contents of a file it reads come back inside the signed token.

## Proof of concept

`handleOAuthToken` (`components/oauthToken.ts`) checks `steam_userid` against `^\d{1,20}$` and `epic_userid` against `^[\da-f]{32}$`, but the Apple case sets `external_userid = req.body.apple_userid || ""` with no check. With no `pId` in the body it calls `getExternalUserData(external_userid, "appleids", "h3")`, which runs `` fs.readFile(join("userdata", "appleids", `${externalUserId}.json`)) `` in `components/databaseHandler.ts`. `path.join` collapses `../`, so the read escapes the directory. On a successful read the file contents become `req.body.pId`, which is signed into the returned token as `sub`.

```
POST /oauth/token
Content-Type: application/json

{"grant_type": "external_apple", "apple_userid": "../users/<some-uuid>"}
```

The server reads `userdata/appleids/../users/<some-uuid>.json` and returns an `access_token` whose `sub` is that file's contents; decode the token to read them. `/oauth/token` is registered before the JWT check in `components/index.ts`, so no authentication is needed. If the target file is absent, the Apple branch instead creates a new `.json` file at that path.

## Impact

An unauthenticated caller reads any `.json` file the server process can reach, including other players' profiles under `userdata/`, and can create a new `.json` file at an arbitrary path (its content is a generated UUID). The read is limited to paths ending `.json`, and the write only creates, it never overwrites. Validating `apple_userid` the way Steam and Epic already are closes it.

## Patch

A patch has been released in v8.10.2. It can be found in the commit https://github.com/thepeacockproject/Peacock/commit/006607484d005ae2692e2bea2abf5e7e93e2c944.

## Reference

- https://github.com/thepeacockproject/Peacock/security/advisories/GHSA-wfcf-8p9m-rqjw
- https://github.com/thepeacockproject/Peacock/commit/006607484d005ae2692e2bea2abf5e7e93e2c944
