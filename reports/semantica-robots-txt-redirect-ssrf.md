---
title: SSRF via unguarded robots.txt fetch in WebIngestor
summary: A site whose robots.txt redirects to an internal address makes Semantica's web ingestor follow it, getting past the SSRF guard on the page fetch itself.
ghsa: GHSA-pxgm-jpwx-8vg9
repo: semantica-agi/semantica
severity: medium
cwes: [CWE-918]
ecosystem: pypi
packages:
  - { name: semantica, affected: '>= 0.0.1, <= 0.7.0', patched: 0.8.0 }
fixes:
  - https://github.com/semantica-agi/semantica/pull/2350
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: KaifAhmad1, role: remediation_developer }
  - { login: KaifAhmad1, role: coordinator }
timeline:
  - { date: 2026-11-21, event: reported }
  - { date: 2026-12-08, event: patched }
  - { date: 2026-12-08, event: released, note: 0.8.0 }
  - { date: 2026-12-08, event: published }
links:
  - { label: 0.8.0 release notes, url: 'https://github.com/semantica-agi/semantica/releases/tag/v0.8.0' }
---

## Status

Fixed in Semantica 0.8.0 (released 2026-12-08). Affected versions: 0.0.1 through 0.7.0 only; 0.8.0 and later are not affected. Upgrade with `pip install -U semantica`; the latest release is not affected.

## Summary

`WebIngestor.ingest_url()` fetches `<host>/robots.txt` through Python's stdlib `RobotFileParser.read()`, which follows redirects and resolves DNS itself, with none of the SSRF protection applied to the page fetch. An attacker whose server returns a `302` from `/robots.txt` to an internal address makes the ingestor follow it, reaching loopback, private and link-local/metadata addresses such as `169.254.169.254` that `request_with_ssrf_guard` is built to block. `respect_robots` is `True` by default, so this runs on every `ingest_url`, `crawl_sitemap` and `crawl_domain` call.

## Details

`ingest_url()` calls `validate_url_for_request(url)` before the robots check (the comment there even says the robots fetch "must not reach blocked addresses"), but that only validates the page host, once. The robots request itself is made by `RobotsChecker.can_fetch()`, which builds `urljoin(domain, "/robots.txt")` and calls `RobotFileParser.read()`. `read()` uses `urllib.request.urlopen`, which follows 301/302/303/307/308 redirects with no re-validation and does its own DNS resolution with no IP pinning. The page fetch instead goes through `request_with_ssrf_guard` (ssrf.py), which disables redirects, re-validates every `Location` hop, and pins the connection to the validated IP against DNS rebinding. The robots fetch has none of that, so the guard is bypassed through either a redirect from the attacker's `/robots.txt` or a DNS rebind between the page-host validation and the separate robots resolution. This is a different code path from the JSON-LD `@context` SSRF fixed as GHSA-mf9v-j53m-fw35.

## Proof of concept

`RobotsChecker.can_fetch()` performs, for the URL's host, exactly:

```python
from urllib.robotparser import RobotFileParser
p = RobotFileParser()
p.set_url("http://attacker.example/robots.txt")
p.read()   # /robots.txt replies 302 Location: http://169.254.169.254/latest/meta-data/...
           # urllib follows it and issues the GET to the metadata endpoint
```

Confirmed on loopback: a server whose `/robots.txt` returns `302 Location: http://127.0.0.1:<port>/latest/meta-data/iam/security-credentials/` makes that internal port receive the request. The same target through `request_with_ssrf_guard` is rejected, since `127.0.0.0/8` and `169.254.0.0/16` are in `BLOCKED_NETWORKS`.

## Impact

Any ingest of a user-supplied URL can be steered into GET requests against loopback, private and link-local/metadata addresses the guard is meant to block. The robots body isn't returned to the caller, so this is a blind SSRF: an attacker can reach internal HTTP services and cloud-metadata endpoints and read the robots allow/deny result as a weak oracle, but not the response itself.

## Workaround

Set `respect_robots=False` on the `WebIngestor` to skip the robots fetch until it routes through the same guard as the page fetch.
