---
title: 'SSRF: private-IP blocklist bypassed by DNS hostname resolution'
summary: MyTube's private-IP check never looks up the hostname, so a public name that points at an internal address lets anyone make the server send requests into your network.
ghsa: GHSA-ppj6-v966-7mx3
repo: franklioxygen/MyTube
severity: medium
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: franklioxygen/MyTube, affected: '<= 1.11.19' }
fixes:
  - https://github.com/franklioxygen/MyTube/pull/541
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: franklioxygen, role: remediation_developer }
timeline:
  - { date: 2026-11-06, event: reported }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-11-09, event: released, note: 1.11.20 }
  - { date: 2026-11-09, event: published }
---

## Summary

`validateUrl` (`src/utils/securityUrl.ts`) rejects a URL only when its hostname is literally a private IP, but it never resolves the name. A public DNS record that points at a loopback, link-local or RFC1918 address passes the check, and the server then connects to that internal address. Login is off in the shipped default (`loginEnabled: false`), so an unauthenticated caller reaches the fetches this guard is the only protection for.

## Proof of concept

Simplest path - `GET /api/check-playlist` is CSRF-exempt (GET is ignored) and runs `validateUrl` before handing the URL to yt-dlp, so no token is needed:

```
curl 'https://HOST/api/check-playlist?url=http://localtest.me:8080/'
```

`localtest.me` resolves to `127.0.0.1`; swap in any name whose A record is an internal IP. The server resolves and connects to it.

`POST /api/download` hits the same guard but is CSRF-protected, so it returns `403 EBADCSRFTOKEN` without a token. That's no barrier for an unauthenticated caller: `csrfTokenProvider` runs on every response and the anonymous session id is the constant `anonymous`, so grab `X-CSRF-Token` and the `mytube_csrf` cookie off any GET and replay both:

```
# anonymous token + cookie, from any GET
curl -i https://HOST/ | grep -i -e x-csrf-token -e set-cookie

curl -X POST https://HOST/api/download \
  -H 'Content-Type: application/json' \
  -H 'X-CSRF-Token: <token>' \
  -b 'mytube_csrf=<cookie>' \
  -d '{"youtubeUrl":"http://localtest.me:8080/"}'
```

## Impact

On a default login-disabled instance an unauthenticated attacker makes the server issue requests to loopback, link-local (including `169.254.169.254`) and RFC1918 addresses - exactly what the private-IP check exists to stop. That's a blind SSRF: internal reachability and port probing.

Title disclosure is limited. `GET /api/download-status` returns the title yt-dlp extracted, but only when the internal target serves a page yt-dlp recognises as media; a plain page comes back as the fallback "Video". So it's a conditional oracle, not a general one.

Not demonstrated: reading arbitrary response bodies, or exfiltrating cloud-metadata credentials. The request to the metadata address is made, but its response isn't handed back to the caller.
