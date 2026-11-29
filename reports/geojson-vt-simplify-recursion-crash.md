---
title: Uncontrolled recursion in GeoJSON line simplification
summary: One crafted line of about 5,000 points overflows the stack in geojson-vt's line simplification, so a single small GeoJSON file can crash tile generation.
ghsa: GHSA-hf68-9v92-hfwc
repo: maplibre/geojson-vt
severity: medium
cwes: [CWE-674]
ecosystem: npm
packages:
  - { name: '@maplibre/geojson-vt', affected: '<= 6.1.1' }
fixes:
  - https://github.com/maplibre/geojson-vt/pull/218
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: HarelM, role: coordinator }
  - { login: HarelM, role: remediation_developer }
  - { login: birkskyum, role: remediation_reviewer }
  - { login: wayofthefuture, role: remediation_reviewer }
timeline:
  - { date: 2026-10-02, event: reported }
  - { date: 2026-10-04, event: patched }
  - { date: 2026-10-04, event: released, note: 6.1.2 }
  - { date: 2026-10-07, event: published }
links:
  - { label: 6.1.2 release notes, url: 'https://github.com/maplibre/geojson-vt/releases/tag/v6.1.2' }
---

## Summary

`GeoJSONVT` simplifies every LineString and every polygon ring by default, and the optimized Douglas-Peucker routine `simplify()` (`src/simplify.ts`) recurses once for each vertex it splits off a segment. When a line's vertices are arranged so that each split peels a single vertex, the recursion depth grows with the vertex count rather than with its logarithm, and the call stack overflows. A single `LineString` of about 5,000 points is enough to abort `new GeoJSONVT(data)` with a `RangeError: Maximum call stack size exceeded`, so any application that builds tiles from externally supplied GeoJSON can be taken down by one small document.

## Proof of concept

Installed from npm: `npm install @maplibre/geojson-vt@6.1.1`, then run with Node:

```js
import {GeoJSONVT} from '@maplibre/geojson-vt';

// One LineString whose vertices zig-zag with a slowly growing amplitude,
// so Douglas-Peucker keeps splitting off a single vertex at a time.
const coordinates = [];
for (let i = 0; i < 10000; i++) {
  const lon = -179 + 358 * (i / 10000);
  const lat = (i % 2 ? 1 : -1) * (1 + i * 1e-4);
  coordinates.push([lon, lat]);
}

// Default options (tolerance 3 > 0), so simplify() runs on load.
new GeoJSONVT({type: 'LineString', coordinates});
// RangeError: Maximum call stack size exceeded  (thrown from simplify)
```

The whole stack is `simplify` frames. The crossover on Node 22 is about 5,000 points (4,500 is fine, 5,000 throws). A normal map-shaped line of the same size simplifies without trouble, so it's the arrangement of the vertices, not the count.

## Impact

Loading one crafted document crashes tile generation, so any service that tiles user-supplied or third-party GeoJSON with `geojson-vt` (directly, or via `maplibre-gl` / `mapbox-gl` GeoJSON sources, where it runs in a web worker) can be denied service by a single bounded request of about 150 KB. The repo already treats crafted-GeoJSON recursion as in scope: GHSA-75qh-632x-j5pr capped nested `GeometryCollection` depth for the same `RangeError`, and PR #156 fixed another on the update path. Neither touches `simplify()`, and the tie-break at `simplify.ts:28-37` (mapbox/geojson-vt#104) only helps when candidate vertices share an exact distance, not when the distances are distinct as here. The simplify recursion stays unbounded.
