---
title: DNS-rebinding SSRF in webhook post-process URL guard
summary: Any logged-in m3u-editor user can point a webhook at a rebinding hostname and read back responses from the internal services and cloud metadata its guard was meant to block.
ghsa: GHSA-jg8w-h6xp-xvxr
repo: m3ue/m3u-editor
severity: medium
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: m3ue/m3u-editor, affected: '<= 0.14.1', patched: 0.14.2 }
fixes:
  - https://github.com/m3ue/m3u-editor/commit/8ad2f71a9d80b5c1a2fe5e3179a236f2d0b43479
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: sparkison, role: remediation_developer }
timeline:
  - { date: 2026-11-05, event: reported }
  - { date: 2026-11-09, event: triaged }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-11-11, event: released, note: 0.14.2 }
  - { date: 2026-11-11, event: published }
links:
  - { label: 0.14.2 release notes, url: 'https://github.com/m3ue/m3u-editor/releases/tag/v0.14.2' }
---

## Summary

The webhook post-process action fetches an operator-supplied URL on the server. Its guard against internal destinations checks one DNS lookup, but the request then connects with a separate, unpinned lookup, so a rebinding host (or a host with both a public and a private record) reaches `127.0.0.1`, the `169.254.169.254` metadata IP and RFC1918 services anyway. The response body is stored and shown back to the caller, so it's a full-read SSRF.

## Proof of concept

The webhook branch takes the URL from user input and checks it once (`app/Jobs/RunPostProcess.php`):
- line 157: `$url = $metadata['path']`, fully attacker-controlled.
- line 159: `if ($this->isPrivateUrl($url))` rejects a private destination.
- line 384: `isPrivateUrl` resolves with `$ip = gethostbyname($host)` and inspects only that one IP.
- lines 190-217: the fetch calls `Http::...->get($url)` / `->post($url)` with the hostname, so cURL resolves again at connect time, pinned to nothing.

As any logged-in user:
1. Create a "URL" post-process pointing at a host you control, e.g. `http://rebind.example:6379/`. The `url` type isn't admin-gated (`PostProcessResource.php:180`, and `PostProcessPolicy::create` returns `true`); only the "Local file" type is.
2. Answer that host with a low-TTL record: a public IP on the first lookup, `127.0.0.1` (or `169.254.169.254`) on the second. An A+AAAA pair (public A, `::1` AAAA) also works on a dual-stack host, no timing needed.
3. Run a sync on your own playlist or EPG (`PlaylistListener`/`SyncListener` dispatch the job). The server connects to the internal address and writes the response body to the post-process log, which you can read back (`RunPostProcess.php:221-237`).

The logo proxy already defends this exact gap: `PrivateNetworkGuard::get()` pins every hop to the checked IP with `CURLOPT_RESOLVE` (`PrivateNetworkGuard.php:154-182`), and its own comment says pinning "closes the DNS rebinding gap between the check and the connect". The webhook path uses neither `get()` nor pinning, and `redirectGuardOptions()` re-checks redirect hops but, by its own docstring, is "re-checked but not IP-pinned".

## Impact

Any logged-in user, including a non-admin on a multi-user instance, can make the server send GET/POST requests to internal-only services and cloud metadata and read the responses. It's on by default: `allow_private_webhook_urls` is `false`, so the guard is active but bypassable.

Routing the webhook fetch through the pinned `PrivateNetworkGuard::get()` the logo proxy already uses would close it.
