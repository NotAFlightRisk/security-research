---
title: apply_cookies sends every jar cookie on a cross-origin redirect, leaking session cookies
summary: When http.rb follows a redirect to another host, it sends every cookie in the session's jar along too, so whoever the redirect points at gets the user's session cookies.
ghsa: GHSA-ghqf-g6r6-74qp
repo: httprb/http
severity: medium
cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N
score: 5.9
cwes: [CWE-200]
ecosystem: rubygems
packages:
  - { name: http, affected: '>= 6.0.0, < 6.0.5', patched: 6.0.5 }
fixes:
  - https://github.com/httprb/http/commit/3329860d3e9577bf9c1dc451176a9df7607b3be7
  - https://github.com/httprb/http/commit/318d115afbc54e75cf5502f4797669efb7ec15cb
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: p4ck4g3, role: analyst }
  - { login: sferik, role: remediation_developer }
  - { login: sferik, role: coordinator }
  - { login: tarcieri, role: coordinator }
timeline:
  - { date: 2026-09-18, event: reported }
  - { date: 2026-09-18, event: triaged }
  - { date: 2026-12-06, event: patched }
  - { date: 2026-12-06, event: released, note: 6.0.5 }
  - { date: 2026-12-06, event: published }
links:
  - { label: 6.0.5 release notes, url: 'https://github.com/httprb/http/releases/tag/v6.0.5' }
  - { label: 'Issue #705, cross-origin cookie mishandling', url: 'https://github.com/httprb/http/issues/705' }
---

## Summary

When http.rb follows a redirect to a different origin, it re-attaches every cookie in the session's jar to the new request, ignoring each cookie's domain. A cookie set by the original host is sent to the redirect target, so a redirect off the trusted host leaks session cookies to whoever it points at.

## Details

The redirector strips the `Cookie` header on a cross-origin hop (`Request#redirect_headers` compares scheme+host+port and deletes `Cookie` and `Authorization` when they differ). But `Session#perform_redirects` then re-applies cookies from the jar and overrides that:

```ruby
def apply_cookies(jar, request)
  if jar.empty?
    request.headers.delete(Headers::COOKIE)
  else
    request.headers.set(Headers::COOKIE, jar.map { |c| "#{c.name}=#{c.value}" }.join("; "))
  end
end
```

`jar.map` walks the whole jar with no host, path or `secure` matching. The scoped call `jar.cookies(request.uri)` returns only the cookies valid for that request; `jar.map` returns all of them. So the redirector's strip is undone and the victim's cookies are written back onto the cross-origin request. There is no `secure` check either, so a cookie set over https is replayed to an `http://` redirect target in cleartext.

## Proof of concept

Two local servers. The victim sets a cookie and redirects to the attacker origin (127.0.0.1 and localhost are different origins, so the redirector does strip the header, which isolates the leak to `apply_cookies`).

```ruby
require "http"
# victim at http://127.0.0.1:9001/ responds:
#   302 Found
#   Set-Cookie: sess=SECRET; path=/
#   Location: http://localhost:9002/
# attacker at http://localhost:9002/ records the request headers.

HTTP.follow.get("http://127.0.0.1:9001/")
```

The attacker origin receives `Cookie: sess=SECRET`. The same leak happens with an app-supplied cookie and no `Set-Cookie`: `HTTP.cookies(sess: "SECRET").follow.get(url)` where `url` 302s to another origin.

## Impact

Any app that follows redirects with `.follow` (the documented way) and carries session cookies leaks them cross-origin the moment a response redirects off the trusted host, whether through an open redirect on that host or a fetch of an attacker-influenced URL. The stolen session cookie is enough to impersonate the user.


## Additional analysis

A later independent report (credited below) found the same root cause and these further cases, all confirmed on 6.0.4:

- A `Secure` cookie set over https is also sent in cleartext after a redirect to `http:` on the same host, not only to another host.
- `Path` and `Domain` attributes are ignored as well, so a `Path=/admin` cookie is sent to every path and a `Domain=` cookie to unrelated hosts.
- The leak works in the other direction. A cookie set on a 3xx by the host the redirect passes through is sent to the original host on the next hop.
- Persistent sessions (`HTTP.persistent(...).follow`) are affected the same way.

6.0.0 introduced the stripping of `Cookie` and `Authorization` on cross-origin redirects. `Authorization` is stripped correctly, and only `Cookie` is re-added by the session's cookie jar. Releases before 6.0 also send these cookies on redirects, but they made no promise to strip them.

## Patches

Fixed in 6.0.5. Each redirect hop now gets only the cookies that may be sent to its URI, following their `Domain`, `Path` and `Secure` attributes. Cookies supplied by the caller (through `HTTP.cookies` or a `Cookie` header) are sent only while the redirects stay on the original request's origin (scheme, host and port), the same rule as `Authorization`. Once a hop leaves that origin, they are not sent again, even if a later hop returns to it. As a result, an http to https redirect on the same host no longer carries cookies supplied by the caller.

## Workarounds

Do not combine `.follow` with cookies on requests that can be redirected to another host. Follow redirects manually and decide which cookies to send to each `Location`.
