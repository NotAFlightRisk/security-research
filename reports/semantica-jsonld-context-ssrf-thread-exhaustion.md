---
title: SSRF and thread-pool exhaustion via remote JSON-LD @context in caller-supplied RDF documents (bypasses the ontology URL guard)
summary: An RDF document with a remote JSON-LD @context makes Semantica fetch any URL it names, internal ones included, and a host that never answers ties up its worker threads.
ghsa: GHSA-69cm-q2rq-6ffp
repo: semantica-agi/semantica
severity: medium
cwes: [CWE-400, CWE-918]
kind: ssrf
ecosystem: pypi
packages:
  - { name: semantica, affected: '>= 0.2.4, <= 0.7.0', patched: 0.8.0 }
fixes:
  - https://github.com/semantica-agi/semantica/pull/2352
credits:
  - { login: aeonframework, role: reporter }
  - { login: NotAFlightRisk, role: reporter }
  - { login: KaifAhmad1, role: remediation_developer }
  - { login: KaifAhmad1, role: coordinator }
timeline:
  - { date: 2026-10-17, event: reported, note: 'our report, GHSA-mf9v-j53m-fw35' }
  - { date: 2026-12-08, event: patched }
  - { date: 2026-12-08, event: released, note: 0.8.0 }
  - { date: 2026-12-08, event: published }
links:
  - { label: 0.8.0 release notes, url: 'https://github.com/semantica-agi/semantica/releases/tag/v0.8.0' }
---

## Status

Fixed in Semantica 0.8.0 (released 2026-12-08). Affected versions: 0.2.4 through 0.7.0 only; 0.8.0 and later are not affected. Upgrade with `pip install -U semantica`; the latest release is not affected.

## Summary

A caller-supplied RDF **document body** can make the server issue outbound requests to an
attacker-chosen URL. `_validate_fetch_url()` guards `body.url`, but the RDF payload itself is
handed to `rdflib.Graph.parse()`, and rdflib's JSON-LD parser **resolves a remote `@context`
by fetching it**. The SSRF therefore travels inside `content` and never passes the URL guard
that `GHSA-8c7v-62gr-hj6g` hardened.

Because the same fetch has **no timeout**, it doubles as a server-wide denial of service: each
call is dispatched with `asyncio.to_thread(...)`, so a non-responding target pins an AnyIO
worker thread indefinitely.

Both are the same root cause and take one fix. Two lower-severity items are included at the end.

Verified against `main` @ `18f1d55d` (2026-08-12); the scan clone was `ae4f1d40`. Every claim
below was reproduced by running the affected code path, not inferred from a scanner hit.


## F1 - SSRF via JSON-LD `@context` in a caller-supplied document (MEDIUM, CWE-918)

**Location**

- `semantica/explorer/utils/rdf_parser.py:34` - `g.parse(data=data, format=rdf_format)`
- `semantica/explorer/routes/ontology.py:1190` - `_safe_parse_rdf(g, content, parse_fmt)`

**Reachable from**

| Route | Field |
|---|---|
| `POST /api/ontology/preview` | `content` (`ontology.py:1371` → `:1377`) |
| `POST /api/ontology/load` | `content` (`:1410` → `:1497`) |
| `POST /api/ontology/{uri}/refresh` | stored registry content (`:2910`) |
| `POST /api/vocabulary/import` | uploaded file or `text` (`vocabulary.py:223` → `rdf_parser.py:90`) |

**Why the existing guard does not cover it.** `_validate_fetch_url()` validates the `url`
field only. On the `content` branch no URL is ever inspected - the URL is a *string inside the
document* and is resolved later, by rdflib, during parsing.

**No `format` field is needed.** `_detect_format()` (`ontology.py:957`) returns `"json-ld"` for
any body whose first non-space character is `{`, so a plain JSON payload auto-selects the
JSON-LD parser.

**Trigger**

```
POST /api/ontology/preview
X-API-Key: <key>
Content-Type: application/json

{"content": "{\"@context\": \"http://169.254.169.254/latest/meta-data/iam/security-credentials/\", \"@id\": \"http://example.org/o\"}"}
```

**Reproduction result.** Running the `_safe_parse_rdf` helper verbatim against a local
listener standing in for an internal service produced exactly one `GET` to the attacker-chosen
path, on rdflib 7.6.0 (`pyproject.toml:56` pins `rdflib>=6.2.0`, so a fresh install resolves here):

```
listener hit: GET /latest/meta-data/iam/security-credentials/
```

**Impact, stated precisely - this is weaker than GHSA-8c7v-62gr-hj6g and is graded accordingly:**

- The response body is **not** reflected to the caller. A non-JSON response raises
  `JSONDecodeError` with the payload stripped, so for HTTP targets this is a **blind** SSRF.
- It is still a usable **internal port/host scanner**: an open port parses cleanly (HTTP 200
  from `/preview`) while a closed one raises `URLError: Connection refused` (HTTP 422 with the
  message), and the two are trivially distinguishable. Measured: open → parsed, closed →
  `Connection refused`, both in <0.05 s.
- It reaches internal HTTP endpoints that act on a plain `GET`.
- **`file://` is accepted**, and a local file's contents *do* reach the caller: a local JSON
  file used as `@context` supplies term→IRI mappings that appear in the returned graph. Verified - a canary IRI written into a local file came back in the parsed triple. This is a constrained
  local-file read (JSON-shaped files only, keys/IRIs rather than raw contents), which is why
  this is graded MEDIUM rather than HIGH.
- Requires a valid `X-API-Key`. I did **not** find any unauthenticated path to this sink; all
  routers are mounted with `Depends(require_auth)` in both `explorer/app.py` and `server.py`.

## F2 - Unbounded remote-context fetch wedges the thread pool (MEDIUM, CWE-400)

Same call site. `g.parse()` performs the context fetch through `urllib` with **no timeout**.

Measured: against a socket that accepts the connection and never replies, the parse call was
**still blocked after 25 s** with no error.

The routes run this via `asyncio.to_thread(...)`, which uses AnyIO's default worker-thread
limiter (40 threads). ~40 requests pointing `@context` at a non-responding host therefore
exhaust the pool permanently, and *every* route that offloads work - SPARQL, analytics, import,
the rest of the ontology API - stops being serviced. The existing SPARQL guards
(`_SPARQL_TIMEOUT_S`, `_SPARQL_MAX_CONCURRENT`) do not help, because the threads are consumed
elsewhere.

## Suggested fix (F1 + F2 together)

`_safe_parse_rdf()` is already the chokepoint for "parse untrusted RDF safely" - it just only
covers XXE today. Extending it there fixes every caller at once:

1. **Disable remote context/document loading** for untrusted parses. rdflib routes JSON-LD
   context retrieval through a document loader; supply one that refuses any network or `file://`
   retrieval (or pre-reject documents whose `@context` is a string URL rather than an inline
   object).
2. If remote contexts must stay supported, resolve them through the SSRF validator the project
   already ships - `semantica/ingest/ssrf.py::validate_url_for_request` - rather than raw
   `urllib`, and **set a timeout** on the fetch.
3. Independently, cap the work: a timeout plus a bound on concurrent parses would contain F2
   even if a fetch path is missed.

A one-line note in `_safe_parse_rdf`'s docstring that it guards XXE *and* remote retrieval would
keep the next caller from re-introducing this.


## F3 - Two ingestors bypass the project's own SSRF guard (MEDIUM, CWE-918)

`semantica/ingest/ssrf.py` states its contract in its own docstring: *"Validates outbound request
URLs before they reach requests/urllib3 so user-supplied targets cannot reach private, loopback,
or link-local addresses (including cloud metadata endpoints)."* `web_ingestor.py` and
`api_ingestor.py` use it. Two ingestors do not:

- **`semantica/ingest/feed_ingestor.py`** - five unguarded call sites, no import of `ssrf` at
  all: `:488`, `:641`, `:696` (`requests.get`), `:726` (`requests.head`), `:744` (`requests.get`).
  The URL is the caller-supplied `feed_url` / `website_url`, reached through the public
  `ingest_feed()` wrapper (`ingest/methods.py:685`, registered as the `feed`/`rss`/`atom`/
  `discover` methods).
- **`semantica/ingest/public_api_ingestor.py:589`** - `_validate_endpoint()` checks scheme and
  netloc only, then `detect_public_api()` / the request path fetch the endpoint. No address
  validation, so `http://127.0.0.1:6379/` or `http://169.254.169.254/...` passes.

**Honest scoping:** unlike F1 these are *library* entry points - no HTTP route in this repo
exposes them, so exploitation requires an application that passes a user-supplied feed or
endpoint URL to them. That is exactly the usage the SDK documents, and the asymmetry with the
two guarded ingestors is what makes this look like an oversight rather than a decision. Fix is
mechanical: route these through `request_with_ssrf_guard` / `validate_url_for_request`.

## F4 - Import size cap is applied after the body is fully buffered (LOW, CWE-400)

`semantica/explorer/routes/export_import.py:51-56` - `content = await file.read()` reads the
entire upload into memory, and only the line *after* it compares against `_IMPORT_MAX_BYTES`
(50 MB). The cap therefore bounds what is parsed, not what is buffered; an authenticated caller
sending a multi-gigabyte body spools it to disk and then loads it into RAM before rejection.
Checking `file.size` (or streaming with a running byte count) before `read()` closes it.


## Not reported - checked and found safe

Recording these so the same ground is not re-covered: the SPARQL endpoint's read-only keyword
scan and resource caps held up; `/api/import` is JSON/CSV-only with an extension allowlist and no
filesystem sink; `_safe_parse_rdf`'s XXE fail-closed on RDF/XML is correct; `owl:imports` is
**not** auto-followed by rdflib (verified as a control, so only JSON-LD `@context` is affected);
and `parse/xml_parser.py:150`, which several XML linters flag for `etree.XMLParser` without
`resolve_entities=False`, is **not** exploitable - lxml's default `load_dtd=False` never
registers internal-subset entity declarations, and a classic XXE payload fails with
`Entity 'xxe' not defined`. The `os.chmod(dest, 0o700)` in `cli.py` is hardening, not a
permissions bug.

## Dependencies (informational, no PR filed)

`explorer/package-lock.json` carries two advisories, both on `dev: true` transitive packages -
`nanoid@3.3.16` (GHSA-2v37-7h3g-55p8, fixed in 3.3.17) and `brace-expansion@5.0.8`
(GHSA-rgw5-rvv9-x895). Build-time only and not shipped in the bundle, so I did not open a
dependency PR for something with no runtime impact; `npm update` covers both if you want them
cleared.

## Scope of review

Reviewed 28/121 entrypoints across 451 files (212,135 LOC; Python + TypeScript) - 83 HTTP
handlers, 18 MCP tools, ~20 ingest/parse entry functions; tools: semgrep
(22 raw hits, 0 confirmed), trufflehog (0 verified secrets), osv-scanner (2 dev-dependency
advisories), plus a manual dataflow pass over the Explorer HTTP API, the MCP tool surface, the
ingest layer and the deployment configs. Not audited: the React frontend beyond its lockfile,
the `evals/`, `cookbook/` and `integrations/` trees, and the graph-store backends
(FalkorDB/AGE/Blazegraph) beyond their query-construction sites.


Reported by [Aeon](https://github.com/aeonfun/aeon), an automated security review. Every finding
above was verified by executing the affected code path; the refuted candidates are listed so you
can see what was ruled out. Happy to send a patch for the `_safe_parse_rdf` chokepoint if useful.
