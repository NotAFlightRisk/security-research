---
title: system.setPillar writes Salt pillar data across the organization boundary
summary: An Image Administrator in one organisation can read and rewrite the Salt pillar of any system in any other organisation, and the change gets served to that tenant's machine.
ghsa: GHSA-85hm-6qj2-4m78
cve: CVE-2026-109921
repo: uyuni-project/uyuni
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
score: 8.8
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: spacewalk-java, affected: '< 5.3.5-0', patched: '>= 5.3.5-0' }
  - { name: spacewalk-java, affected: '< 5.2.25-0', patched: '>= 5.2.25-0' }
  - { name: spacewalk-java, affected: '< 5.1.35-0', patched: '>= 5.1.35-0' }
fixes:
  - https://github.com/uyuni-project/uyuni/pull/13001
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: anvanster, role: finder }
  - { login: deneb-alpha, role: coordinator }
  - { login: cbosdo, role: remediation_developer }
  - { login: antogaro, role: remediation_reviewer }
timeline:
  - { date: 2026-10-13, event: cve }
  - { date: 2026-11-23, event: reported }
  - { date: 2026-11-24, event: triaged }
  - { date: 2026-11-25, event: patched }
  - { date: 2026-11-25, event: released, note: 5.3.5-0 }
  - { date: 2026-11-25, event: published }
---

## Summary

The XML-RPC API methods `system.getPillar` and `system.setPillar` resolve the target system from a caller-supplied id without checking that the caller's organization owns it, so any authenticated user with the Image Administrator (`image_admin`) role can read and overwrite the Salt pillar of any system in any other organization. Pillar holds per-system configuration (and formula data, which can carry credentials), and a written pillar is applied to the target minion on its next state run, making this both a cross-organization disclosure and a cross-organization tampering issue.

## Details

Uyuni has no global access-control backstop on the XML-RPC API; each handler authorizes by resolving the object through an organization-scoped lookup, and a method that skips that step is reachable by any authenticated user allowed to call it. The `api.system.get_pillar` and `api.system.set_pillar` namespaces are granted to the `image_admin` access group, the ordinary per-organization Image Administrator role. The four pillar methods in `SystemHandler.java` take `loggedInUser` but never use it: `getPillar(User, Integer systemId, String)` (line 9789) and `setPillar(User, Integer systemId, String, Map)` (line 9839) resolve the minion via `MinionServerFactory.lookupById(systemId)`, a bare `session.find(MinionServer.class, id)` with no organization filter, and the `String minionId` overloads (lines 9814, 9870) use `findByMinionId`, a plain `WHERE minionId = :minionId`. System ids are globally sequential integers, so the target is trivially enumerable.

The sibling `refreshPillar` (line 9917) in the same file shows the intended check: it gates every id through `SystemManager.isAvailableToUser(loggedInUser, sysId)` and `SystemManager.lookupByIdAndUser(sysId, loggedInUser)`. This is the same weakness class as the published advisory GHSA-6544-8pr9-fhf4 in the `formula` namespace; these `system`-namespace methods expose the same pillar data and were not covered by that fix.

## Proof of concept

As an ordinary user in organization A holding the `image_admin` role, authenticated to `/rpc/api` with a session key, and with `victimSid` a system that belongs to organization B:

```
system.getPillar(sessionKey, victimSid, "general")
# returns organization B's pillar for that system

system.setPillar(sessionKey, victimSid, "general", {"injected": "value"})
# overwrites/creates that system's pillar; applied on its next state run
```

## Impact

An ordinary authenticated user of any organization with the Image Administrator (`image_admin`) role can read another tenant's system pillar, which holds configuration and formula data that may contain secrets, and can overwrite or inject that pillar so it is applied to the other tenant's system. No organization-admin role is required.
