---
title: Nested private/protected fields disclosed via distinct on a parent
summary: Asking express-restify-mongoose for the distinct values of a parent path hands back the whole subdocument, so any client can read nested private and protected fields.
ghsa: GHSA-mw97-rqg3-p236
repo: florianholzapfel/express-restify-mongoose
severity: medium
cwes: [CWE-200]
ecosystem: npm
packages:
  - { name: express-restify-mongoose, affected: '<= 9.0.13' }
fixes:
  - https://github.com/florianholzapfel/express-restify-mongoose/commit/5bb853a9b9ddbdce0d4cc261be30d5ab88924793
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: florianholzapfel, role: remediation_developer }
timeline:
  - { date: 2026-11-09, event: reported }
  - { date: 2026-11-10, event: triaged }
  - { date: 2026-11-11, event: patched }
  - { date: 2026-11-11, event: released, note: 9.0.14 }
  - { date: 2026-11-11, event: published }
---

## Summary

A field marked `access: "private"` or `access: "protected"` should never reach a REST client, and `GET /Model?distinct=<field>` used to return them directly (GHSA-cgjx-mwpx-47jv). The fix added `isDistinctExcluded`, which rejects a `distinct` whose value exactly matches an excluded path. The check only compares the exact path, so a `distinct` on a non-excluded parent of an excluded leaf still returns the whole subdocument, leaf included. Any client who can `GET` a collection can read nested private or protected values for every document.

## Proof of concept

A protected (or private) field nested under an ordinary parent:

```js
const User = mongoose.model("User", new mongoose.Schema({
  name: String,
  contact: {
    email: String,
    phone: { type: String, access: "protected" },
  },
}));
restify.serve(router, User); // default options
```

- `GET /api/v1/User` correctly omits `contact.phone`.
- `GET /api/v1/User?distinct=contact.phone` is rejected and returns `[]` (the GHSA-cgjx guard).
- `GET /api/v1/User?distinct=contact` returns `[{"email":"...","phone":"+1-555-0100"}]`, disclosing the protected `phone` for every user.

A top-level `access: "private"` leaf leaks the same way whenever it sits under any queryable parent path.

## Details

`isDistinctExcluded` (`dist/operations.js`) does `getExcluded(...).includes(req.erm.query.distinct)`, an exact-string check, so a parent path never matches. The results then pass through `filterObject` and `weedout` (`dist/resource_filter.js`, `dist/weedout.js`), but `weedout` walks each excluded path (`contact.phone`) from the model root, while a `distinct=contact` result is an array of bare `contact` subdocuments, so the path no longer lines up and nothing is removed.

## Impact

With no access control configured (the default), any client reads private and protected nested field values across the whole collection by naming a parent path in `distinct`. This is the disclosure GHSA-cgjx-mwpx-47jv fixed, still reachable through a parent path. Reproduced against the published 9.0.13 release.
