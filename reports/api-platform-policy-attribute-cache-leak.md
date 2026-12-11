---
title: Policy-protected properties leak across users via the attribute cache
summary: In API Platform on a long-running worker, a field guarded only by a policy is cached after the first allowed user sees it, so everyone after them can read it too.
ghsa: GHSA-cwhh-732q-p35c
repo: api-platform/core
severity: low
cvss: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N
score: 3.1
cwes: [CWE-524, CWE-639]
ecosystem: packagist
packages:
  - { name: api-platform/core, affected: '< 4.4.7', patched: 4.4.7 }
  - { name: api-platform/core, affected: '>= 5.0.0, < 5.0.6', patched: 5.0.6 }
  - { name: api-platform/serializer, affected: '< 4.4.7', patched: 4.4.7 }
  - { name: api-platform/serializer, affected: '>= 5.0.0, < 5.0.6', patched: 5.0.6 }
fixes:
  - https://github.com/api-platform/core/commit/5248f9a028bf9ce509386f83b655a041e084a41c
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: thientd, role: finder }
  - { login: soyuka, role: remediation_developer }
timeline:
  - { date: 2026-10-12, event: reported }
  - { date: 2026-11-03, event: triaged }
  - { date: 2026-11-06, event: patched }
  - { date: 2026-11-06, event: released, note: '4.4.7 and 5.0.6' }
  - { date: 2026-11-06, event: published }
links:
  - { label: 4.4.7 release notes, url: 'https://github.com/api-platform/core/releases/tag/v4.4.7' }
  - { label: 5.0.6 release notes, url: 'https://github.com/api-platform/core/releases/tag/v5.0.6' }
---

## Summary

`AbstractItemNormalizer::isCacheKeySafe()` decides whether a resource's allowed-property list can be cached and reused, but it checks only `getSecurity()` and never `getPolicy()`. A property guarded solely by `#[ApiProperty(policy: ...)]` is still access-checked per object by `canAccessAttribute()` (which reads `getSecurity() ?? getPolicy()`), yet its class is treated as cache-safe, so the first object's decision is cached and reused for later objects and later requests. A user can then read another user's policy-protected field. `isCacheKeySafe()` was added to fix GHSA-pjhx-3c3w-9v23 for `security`, and never covered `policy`.

## Proof of concept

Reproduced on `api-platform/core` 5.0.3 from Packagist, through the published `ApiPlatform\Hal\Serializer\ItemNormalizer`. A resource has a property guarded only by `policy` whose checker grants it to the owner alone. The owner serializes their own item and the property is included. A second viewer who owns nothing then serializes the same item through the same normalizer instance (a long-running worker: Octane, RoadRunner, Swoole, or a persistent Symfony kernel), and gets the owner's value back.

```
owner   /accounts/1  -> {"id":1,"name":"Alice","ssn":"SSN-111-ALICE"}   (owner, allowed)
viewer  /accounts/1  -> {"id":1,"name":"Alice","ssn":"SSN-111-ALICE"}   (not owner, leaked)
```

The checker is consulted once for `/accounts/1`, not twice. Switch the property from `policy` to `security` and `isCacheKeySafe()` returns false, the cache is skipped, and the second viewer correctly gets no `ssn`. Same object-dependent check, enforced identically, gated differently.

## Impact

A viewer reads a property their own policy forbids, because an earlier request cached an authorized viewer's decision for that resource class. In the Laravel bridge `policy` is the only way to guard a property, so any Laravel app doing so on a long-running worker is affected under default config. The fix is to have `isCacheKeySafe()` also return false when `getPolicy()` is set.
