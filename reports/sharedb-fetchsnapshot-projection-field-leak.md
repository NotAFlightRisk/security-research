---
title: Fetching a snapshot through a projection returns hidden fields when the database projects snapshots
summary: A client limited to a projection can read every hidden field of a document by fetching a snapshot instead, on sharedb-mongo and any other adapter that projects snapshots.
ghsa: GHSA-gg56-g99c-3qm3
repo: share/sharedb
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
score: 6.5
cwes: [CWE-200, CWE-863]
ecosystem: npm
packages:
  - { name: sharedb, affected: '<= 7.0.2', patched: 7.0.3 }
fixes:
  - https://github.com/share/sharedb/commit/48d1703575606c3d28e51d3f05b3b44c4968ddc1
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: alecgibson, role: remediation_developer }
timeline:
  - { date: 2026-11-11, event: reported }
  - { date: 2026-11-11, event: triaged }
  - { date: 2026-11-12, event: patched }
  - { date: 2026-11-12, event: released, note: 7.0.3 }
  - { date: 2026-11-12, event: published }
links:
  - { label: 7.0.3 release notes, url: 'https://github.com/share/sharedb/releases/tag/v7.0.3' }
---

## Summary

`fetchSnapshot` and `fetchSnapshotByTimestamp` return every field of a document to a client that only has access to a projection, when the database adapter projects snapshots itself (`projectsSnapshots = true`, which the official `sharedb-mongo` sets). A projection is the app's field-level read control, so a client granted only `{title: true}` gets back `author` and every other restricted field. This is the same class as GHSA-gj85-q77q-5mw4, in a different code path.

## Details

For `fetch`, `backend.js` passes the projection's fields to the adapter: `fields = projection && projection.fields` and `db.getSnapshot(collection, id, fields, ...)` (line 418), so a projecting adapter strips the restricted fields in the query. The snapshot-fetch paths never pass fields. `_fetchSnapshot` calls `db.getSnapshot(collection, id, null, null, ...)` (line 829), and the version and timestamp branches rebuild the snapshot from unprojected ops. ShareDB's in-process stripping in `_sanitizeSnapshots` (line 284) is the only remaining guard, but it runs only when its projection argument is set, and `_getSnapshotProjection` (line 310) returns `null` whenever `db.projectsSnapshots` is true. So on a projecting adapter neither the database nor ShareDB strips the fields, and the full document reaches the client.

## Proof of concept

With `sharedb-mongo` (which sets `projectsSnapshots = true`) and a projection exposing one field:

```js
backend.addProjection('bookTitles', 'books', {title: true});
// doc 'don-quixote' = {title: 'Don Quixote', author: 'Miguel de Cervantes'}
connection.fetchSnapshot('bookTitles', 'don-quixote', null, function(err, snapshot) {
  // snapshot.data.author === 'Miguel de Cervantes'  -> restricted field leaked
});
```

The project's own test `test/client/snapshot-version-request.js:345` ("applies the projection to a snapshot") asserts `author` comes back `undefined` for this exact call. It passes only because the suite runs against the in-memory adapter, where `projectsSnapshots` is false and `_sanitizeSnapshots` does strip. The same call against `sharedb-mongo` returns `author`.

## Impact

A client restricted to a projection can read every field of any document reachable through that projection, including the fields the projection exists to hide, by calling `fetchSnapshot` or `fetchSnapshotByTimestamp` instead of `fetch`, unless the app also removes those fields in `'readSnapshots'` middleware. The projection is the field-level access control, so this bypasses it. GHSA-gj85-q77q-5mw4 fixed the same leak on the query-resubscribe poll path; these two snapshot-fetch paths were not covered.

The one-line fix direction: pass the registered projection to `_sanitizeSnapshots` in both methods regardless of `db.projectsSnapshots`, since those paths never request a projected snapshot from the adapter.

## Patches

Fixed in 7.0.3. `fetchSnapshot()` and `fetchSnapshotByTimestamp()` now always apply the projection, since their snapshots never come from a projected read.

## Workarounds

Set `projectsSnapshots` to `false` on the database adapter, so ShareDB applies the projection to every snapshot itself. That's a no-op on snapshots the database has already projected:

```js
const db = new ShareDBMongo(url)
db.projectsSnapshots = false
const backend = new ShareDB({db})
```
