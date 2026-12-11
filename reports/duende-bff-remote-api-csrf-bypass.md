---
title: Dynamic-frontend remote API proxy (WithRemoteApis) skips the BFF anti-forgery header
summary: A cross-site page can make a signed-in user's browser call the APIs behind WithRemoteApis routes with their access token, as the anti-forgery header is never checked.
ghsa: GHSA-4j63-5v5f-xcc4
repo: DuendeSoftware/products
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N
score: 6.5
cwes: [CWE-352]
ecosystem: nuget
packages:
  - { name: Duende.BFF.Yarp, affected: 4.3.0, patched: 4.3.1 }
  - { name: Duende.BFF.Yarp, affected: '>=4.2.0-preview.1,<4.2.1', patched: 4.2.1 }
  - { name: Duende.BFF.Yarp, affected: '>=4.1.0,<4.1.3', patched: 4.1.3 }
  - { name: Duende.BFF.Yarp, affected: '>=4.0.0-preview1,<4.0.4', patched: 4.0.4 }
fixes:
  - https://github.com/DuendeSoftware/products/commit/e8ac729599620e73da12d93efab72b35dc224f85
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Erwinvandervalk, role: coordinator }
timeline:
  - { date: 2026-09-27, event: reported }
  - { date: 2026-09-27, event: triaged }
  - { date: 2026-10-07, event: patched }
  - { date: 2026-10-07, event: released, note: '4.3.1, 4.2.1, 4.1.3 and 4.0.4' }
  - { date: 2026-10-07, event: published }
links:
  - { label: 4.3.1 release notes, url: 'https://github.com/DuendeSoftware/products/releases/tag/bff-4.3.1' }
  - { label: 4.2.1 release notes, url: 'https://github.com/DuendeSoftware/products/releases/tag/bff-4.2.1' }
  - { label: 4.1.3 release notes, url: 'https://github.com/DuendeSoftware/products/releases/tag/bff-4.1.3' }
  - { label: 4.0.4 release notes, url: 'https://github.com/DuendeSoftware/products/releases/tag/bff-4.0.4' }
---

## Summary

Duende.BFF protects its API surface from cross-site requests with a required custom header (`X-CSRF: 1` by default), because a cross-site page cannot set a custom header on a simple request. That check is enforced for local APIs and for statically-mapped remote APIs (`MapRemoteBffApiEndpoint`), but the v4 dynamic-frontend remote API proxy configured with `WithRemoteApis` never applies it.

A request to a `WithRemoteApis` route is served by `MapRemoteRoutesMiddleware` → `RemoteRouteHandler.HandleAsync`, which matches by path prefix, calls `context.SetEndpoint(...)` at request time and forwards upstream with the user's access token attached. Neither that handler nor the middleware checks the header. The core `BffAntiForgeryMiddleware` runs earlier in the pipeline, finds `context.GetEndpoint()` is still `null`, and returns without checking. The `RemoteApi` builder exposes `WithAccessToken`/`WithActivityTimeout`/`WithResponseBufferingAllowed` but no antiforgery option, so a developer cannot require the header on this path.

## Proof of concept

Configured against the published packages (Duende.BFF and Duende.BFF.Yarp 4.3.0):

```csharp
services.AddBff()
    .AddRemoteApis()
    .AddFrontends(new BffFrontend(BffFrontendName.Parse("f1"))
        .WithRemoteApis(new RemoteApi("/api", backend).WithAccessToken(RequiredTokenType.User)));

// pipeline: UseAuthentication(); UseBff(); UseAuthorization();
app.MapRemoteBffApiEndpoint("/api2", backend).WithAccessToken(RequiredTokenType.User); // control
```

An authenticated browser request with no `X-CSRF` header:

```
GET /api/data    -> 200, the backend receives the call
GET /api2/data   -> 401, anti-forgery enforced (the static control)
```

The only difference is the proxy registration style.

## Impact

A cross-site page can drive a logged-in user's browser to a `WithRemoteApis` route; the BFF attaches the victim's access token and calls the backend, so state-changing endpoints behind the proxy are actionable (the attacker cannot read the response, but the write lands). This is the class the anti-forgery header is there to stop, and it is enforced on the other two proxy styles.

Whether the session cookie rides the cross-site request depends on its `SameSite`. The dynamic-frontend default is `SameSite=Strict`, which on a single origin blocks a pure cross-site attacker, though a same-site (sibling subdomain) attacker still bypasses it and the header check is gone. Under `SameSite=Lax` a state-changing GET reached by top-level navigation still carries the cookie. The multi-frontend / split-domain hosting this feature is built for needs `SameSite=None`, and there the header is the only CSRF defence left, and it is bypassed.

## Workarounds

If upgrading is not possible:

- Add middleware before `UseBff()` that rejects requests to your `WithRemoteApis` path prefixes when they do not have the anti-forgery header.
- If your deployment allows it, set the session cookie to `SameSite=Strict`. This blocks attackers on other sites, but not attackers on the same site.
- Map remote APIs with `MapRemoteBffApiEndpoint` instead of `WithRemoteApis`. These routes enforce the anti-forgery check.
