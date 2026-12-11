---
title: Arbitrary file read, write and deletion
summary: A ../ in NodeCG's asset routes writes or deletes files anywhere the process can, with no login on the default setup, and other routes read files they shouldn't.
ghsa: GHSA-mgxc-99q3-422v
repo: nodecg/nodecg
severity: critical
cwes: [CWE-22]
ecosystem: npm
packages:
  - { name: nodecg, affected: '<= 2.2.5', patched: 2.2.6 }
  - { name: nodecg, affected: '>= 2.3.0, <= 2.5.3', patched: 2.5.4 }
  - { name: nodecg, affected: '>= 2.6.0, <= 2.8.0', patched: 2.8.1 }
fixes:
  - https://github.com/nodecg/nodecg/commit/9214d6f9e66b8129f29b808a8ce18a148eaaa915
  - https://github.com/nodecg/nodecg/commit/1fd874e1d5f4c0111acb4ee69124aa079d925a29
  - https://github.com/nodecg/nodecg/commit/2a9f8e12a90d343635dc586affb2d964562639ae
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: fGeorjje, role: reporter }
  - { login: Hoishin, role: remediation_developer }
  - { login: TreZc0, role: coordinator }
  - { login: EwanLyon, role: coordinator }
timeline:
  - { date: 2026-11-05, event: reported }
  - { date: 2026-11-17, event: triaged }
  - { date: 2026-12-01, event: patched }
  - { date: 2026-12-01, event: released, note: '2.8.1, 2.5.4 and 2.2.6' }
  - { date: 2026-12-01, event: published }
links:
  - { label: 2.8.1 release notes, url: 'https://github.com/nodecg/nodecg/releases/tag/nodecg-v2.8.1' }
---

## Summary

The asset upload route `POST /assets/:namespace/:category` builds the destination path straight from the request's URL path parameters and does not apply the containment check its sibling download route uses, so a percent-encoded `../` in the `namespace` or `category` segment escapes the assets directory and writes the uploaded file anywhere the NodeCG process can write. Under the shipped default `login.enabled: false` the route requires no authentication; when login is enabled any authenticated user reaches it. The same router's `DELETE` handler shares the identical gap.

Some of the file serving and mutation endpoints read and write the filesystem without enough parent folder validation:
- The asset handling routes do not apply the containment check to the internal asset directory
- The static file serving routes only check the target path to be within the project directory
- The client-side Replicant declaration option is used by server-side without the containment check to the intended directory

## Proof of concept

Reproduced against `multer@1.4.5-lts.1` and `express@4.18.2` (NodeCG's own versions) with NodeCG's storage config. The download route guards the path, the upload route does not:

```
GET  route -> sendFile(parentDir, path.join(parentDir, namespace, category, filePath))  // isChildPath-guarded
POST route -> multer diskStorage filename = `${namespace}/${category}/${originalname}`   // no guard (assets.ts:309-314)
```

The multipart filename is safe (busboy keeps only its basename), but the `:namespace` / `:category` route params are not, and they reach `path.join` unfiltered. A request whose `category` carries an encoded traversal writes outside the assets directory:

```
curl -X POST 'http://nodecg.example/assets/x/..%2f..%2fbundles%2fmybundle%2fgraphics' \
  -F 'file=@payload.html'
```

`category` decodes to `../../bundles/mybundle/graphics`, so the file lands at `<runtimeRoot>/bundles/mybundle/graphics/payload.html` (HTTP 200), outside `assets/`. Any existing directory under the runtime root is a valid target.

## Impact

Writing an HTML file into an installed bundle's `graphics` or `dashboard` directory has it served and script-injected on the NodeCG origin, so the attacker's script runs with full access to the dashboard and the NodeCG API. Overwriting a bundle's extension entry point gives server-side code execution when the bundle next loads. The `DELETE /assets/:namespace/:category/:filename` handler has the same missing check, allowing arbitrary file deletion.

| | Auth required | Other Condition | Impact |
|:-:|:-|:-|:-|
| Asset upload | Yes when login is enabled | Network access to NodeCG. Target directory exists and can be written by NodeCG process. | Arbitrary files can be written or changed in the server file system. Writing certain files can give server-side code execution. |
| Asset delete | Yes when login is enabled | Network access to NodeCG. Target file exists and its directory can be written by NodeCG process. | Arbitrary files can be deleted in the server file system. |
| Static serving | No | Network access to NodeCG. Target file exists and can be read by NodeCG process | Arbitrary files within the NodeCG project directory can be sent. |
| Replicant option | Yes when login is enabled | Network access to NodeCG. Target file is a JSON file and can be read by NodeCG process. | JSON files in the server can be sent. |

## Workarounds

- Enabling login only limits the attack surfaces
- Restrict network access to the NodeCG instance, e.g. firewall
- Run NodeCG with minimum write access to the NodeCG project and bundle directories
