---
title: allow_redirects="safe" SSRF guard bypassed by IPv4-mapped IPv6 and 0.0.0.0 redirect targets
summary: curl_cffi's safe redirect mode is there to block internal addresses, but a redirect to 0.0.0.0 or to an IPv4 address written as IPv6 still reaches localhost and cloud metadata.
ghsa: GHSA-937m-8j27-vx7r
repo: lexiforest/curl_cffi
severity: medium
cwes: [CWE-918]
ecosystem: pypi
packages:
  - { name: curl_cffi, affected: '>= 15.0, <= 0.17.1', patched: 0.17.2 }
fixes:
  - https://github.com/lexiforest/curl-impersonate/pull/384
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: lexiforest, role: remediation_developer }
  - { login: lexiforest, role: coordinator }
timeline:
  - { date: 2026-09-26, event: reported }
  - { date: 2026-12-13, event: triaged }
  - { date: 2026-12-13, event: patched, note: in curl-impersonate }
  - { date: 2026-12-13, event: published }
links:
  - { label: curl-impersonate 2.5.0 release notes, url: 'https://github.com/lexiforest/curl-impersonate/releases/tag/v2.5.0' }
  - { label: The advisory on the default redirect mode, url: 'https://github.com/lexiforest/curl_cffi/security/advisories/GHSA-qw2m-4pqf-rmpp' }
---

## Status

The guard is fixed in curl-impersonate 2.5.0, which now checks the IPv4 address inside a mapped IPv6 one and treats `0.0.0.0` as internal. The advisory gives 0.17.2 as the fixed curl_cffi version, but that wasn't on PyPI yet as of 23 December 2026, and the 0.17.2b1 beta was built before the fix.

The `15.0` at the start of the published range looks like a typo for 0.15.0, as that's the first release with the `"safe"` mode.

## Summary

`curl_cffi` documents `allow_redirects="safe"` (`CurlFollow.SAFE`) as SSRF protection that rejects redirects to internal or private IP addresses. The guard that backs it (in the bundled curl-impersonate native code) resolves the redirect target and blocks private and loopback IPv4 in every encoding, hostnames that resolve to internal addresses, and `[::1]`. It misses two cases: IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are never normalised to their embedded IPv4 before the check, and `0.0.0.0` is not treated as internal. So a redirect target like `http://[::ffff:127.0.0.1]/`, `http://[::ffff:169.254.169.254]/` or `http://0.0.0.0/` sails past the filter and reaches loopback, cloud metadata or RFC1918 hosts, even though the caller opted into the protection.

## Proof of concept

Installed from PyPI (`pip install curl_cffi`), with an attacker endpoint that 302-redirects to an internal target:

```
import curl_cffi
# attacker page returns: 302 Location: http://[::ffff:127.0.0.1]:<internal-port>/
r = curl_cffi.get("http://<attacker-host>/start", allow_redirects="safe", timeout=6)
print(r.status_code, r.text)
```

Result against the shipped 0.16.3 wheel:

```
ipv4-mapped ::ffff:127.0.0.1 : REACHED status=200 body='INTERNAL-SECRET'   (guard bypassed)
0.0.0.0                      : REACHED status=200 body='INTERNAL-SECRET'   (guard bypassed)
control literal 127.0.0.1    : BLOCKED  curl: (7) Redirect to internal IP ... rejected (SSRF protection)
```

The mapped form of `169.254.169.254` reaches cloud metadata the same way, and `::ffff:10.x` / `::ffff:192.168.x` reach RFC1918.

## Impact

An application that follows redirects with `allow_redirects="safe"`, trusting it to stop SSRF, can still be steered to internal services and cloud metadata by an attacker who controls a fetched URL or its redirect target. IPv4-mapped IPv6 defeating an IP denylist is a well-known filter-bypass class, so the gap is an oversight in the guard rather than intended behaviour.

## Caveat

This is a bypass of the opt-in `"safe"` mode only. The default mode follows redirects with no address validation, which is the separately documented behaviour covered by GHSA-qw2m-4pqf-rmpp, so callers who have not enabled `"safe"` are not relying on this protection in the first place.
