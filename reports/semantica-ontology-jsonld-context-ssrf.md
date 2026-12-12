---
title: SSRF via JSON-LD @context in ontology ingestion
summary: A JSON-LD document sent to Semantica's ontology endpoints can name a remote @context, which the server fetches unchecked, reaching internal hosts and cloud metadata.
ghsa: GHSA-mf9v-j53m-fw35
repo: semantica-agi/semantica
severity: medium
cwes: [CWE-918]
ecosystem: pypi
packages:
  - { name: semantica, affected: '>= 0.5.0, <= 0.7.0', patched: 0.8.0 }
fixes:
  - https://github.com/semantica-agi/semantica/pull/2352
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: KaifAhmad1, role: remediation_developer }
  - { login: KaifAhmad1, role: coordinator }
timeline:
  - { date: 2026-10-17, event: reported }
  - { date: 2026-12-08, event: patched }
  - { date: 2026-12-08, event: released, note: 0.8.0 }
  - { date: 2026-12-08, event: published }
links:
  - { label: 0.8.0 release notes, url: 'https://github.com/semantica-agi/semantica/releases/tag/v0.8.0' }
---

## Status

Fixed in Semantica 0.8.0 (released 2026-12-08). Duplicate of [GHSA-69cm-q2rq-6ffp](https://github.com/semantica-agi/semantica/security/advisories/GHSA-69cm-q2rq-6ffp): same root cause, same fix. A withdrawal has been requested. Affected versions: 0.5.0 through 0.7.0 only; 0.8.0 and later are not affected. Upgrade with `pip install -U semantica`; the latest release is not affected.

## Summary

The Explorer ontology-ingestion endpoints parse caller-supplied RDF with rdflib, and for the JSON-LD format rdflib fetches any remote `@context` IRI server-side. That fetch does not go through `_fetch_url_sync`, so it bypasses the SSRF guard that protects the endpoints' own `url` parameter. A caller who can reach `POST /api/ontology/preview` or `POST /api/ontology/load` can make the server issue GET requests to internal hosts and cloud-metadata endpoints. This is the same class as the already-published GHSA-8c7v-62gr-hj6g, reached by a path that its fix does not cover.

## Proof of concept

`POST /api/ontology/preview` accepts raw `content` with a `format` (and `{`-leading content auto-detects as `json-ld`), reaching `_parse_rdf_sync` -> `_safe_parse_rdf`. `_safe_parse_rdf` only applies `defusedxml` to XML formats; for `json-ld` it calls `rdflib.Graph().parse(data=..., format="json-ld")` directly, and rdflib resolves a remote `@context` over its own HTTP client with no address check. `/load` reaches the same unguarded rdflib JSON-LD parse through its ontology ingestor.

Against published `semantica` with rdflib installed:

```
from semantica.explorer.utils.rdf_parser import _safe_parse_rdf
import rdflib
payload = b'{"@context": "http://169.254.169.254/latest/meta-data/", "@id": "http://x/a", "name": "y"}'
_safe_parse_rdf(rdflib.Graph(), payload, "json-ld")
```

Parsing issues a server-side GET to `169.254.169.254` while resolving the context. Pointing `@context` at a local listener instead confirms the request arrives. The same JSON sent as `POST /api/ontology/preview` with body `{"content": "..."}` reaches the identical sink, and none of `_validate_fetch_url`'s scheme, private-range, redirect or IP-pinning checks run on it.

## Impact

An actor able to call the ingestion endpoints can drive blind server-side GETs to addresses the operator never supplied, including loopback, RFC1918 and link-local metadata services, defeating the control added for GHSA-8c7v-62gr-hj6g. The endpoints require the configured `X-API-Key`, or any caller when `SEMANTICA_ALLOW_ANONYMOUS=true`. The fetched body is consumed as a JSON-LD context rather than returned, so exfiltration is limited and the primary impact is reaching internal services. The SKOS vocabulary endpoint (`parse_skos_file`) shares the same sink.
