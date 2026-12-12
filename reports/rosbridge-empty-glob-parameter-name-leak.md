---
title: params_glob deny-all still leaks parameter names via get_param_names
summary: Setting params_glob to an empty list should block access to every ROS parameter, but get_param_names ignores it and gives the full list of names to anyone who can connect.
ghsa: GHSA-j9qm-7vhg-6j3h
repo: RobotWebTools/rosbridge_suite
severity: medium
cwes: [CWE-863]
ecosystem: self-hosted
packages:
  - { name: rosbridge_suite, affected: '>= 4.0.0, < 4.3.0', patched: 4.3.0 }
  - { name: rosbridge_suite, affected: '>= 3.0.0, < 3.4.0', patched: 3.4.0 }
  - { name: rosbridge_suite, affected: '>= 2.1.0, < 2.8.0', patched: 2.8.0 }
  - { name: rosbridge_suite, affected: '< 2.0.9', patched: 2.0.9 }
fixes:
  - https://github.com/RobotWebTools/rosbridge_suite/pull/1361
  - https://github.com/RobotWebTools/rosbridge_suite/pull/1364
  - https://github.com/RobotWebTools/rosbridge_suite/pull/1365
  - https://github.com/RobotWebTools/rosbridge_suite/pull/1366
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: bjsowa, role: remediation_developer }
  - { login: sea-bass, role: remediation_reviewer }
  - { login: bjsowa, role: coordinator }
timeline:
  - { date: 2026-11-08, event: reported }
  - { date: 2026-11-27, event: triaged }
  - { date: 2026-11-27, event: patched }
  - { date: 2026-12-04, event: released, note: '4.3.0, 3.4.0, 2.8.0 and 2.0.9' }
  - { date: 2026-12-04, event: published }
links:
  - { label: 'The earlier params_glob advisory (GHSA-gw49-rmg5-6f5f)', url: 'https://github.com/RobotWebTools/rosbridge_suite/security/advisories/GHSA-gw49-rmg5-6f5f' }
  - { label: rosbridge_suite on the ROS index, url: 'https://index.ros.org/p/rosbridge_suite/' }
---

## Summary

The fix for GHSA-gw49-rmg5-6f5f switched four of the five `params_glob` guards in rosapi to `any_match()`, but the enumeration guard in `get_param_names` still tests the glob list for truthiness. An empty list is falsy in Python, so setting `params_glob:="[]"` (the documented deny-all) skips the filter and `get_param_names` returns every parameter name on every node. It's the same fail-open the advisory describes, in the one handler the patch missed.

## Proof of concept

At `rosapi/src/rosapi/params.py:439`, `get_param_names` does `if params_glob:` and otherwise falls through to `return params`, the full cross-node list built at lines 420-437. The four fixed siblings (`set_param:221`, `get_param:306`, `has_param:372`, `delete_param:387`) use `if not any_match(name, params_glob):`, and `any_match` returns False for an empty list, so they deny. `get_param_names` doesn't. The glob mapping confirms the input: `get_globs` turns `params_glob:="[]"` into `[]` (`glob_helper.py:29-30`), and `filter_globs` even documents the intended meaning - "An empty list ('[]') still applies filtering and therefore matches nothing". The service `/rosapi/get_param_names` is reachable by any network client: `rosbridge_websocket.py:146` auto-appends `/rosapi/*` to `services_glob`, and the bridge has no authentication in this version.

The leak vs the fixed guards, using the repo's own `any_match` and the `get_param_names` tail logic:

```
params_glob = []                      # operator deny-all
params = ["/robot_driver:api_key", "/db_node:db_password"]
if params_glob:                       # [] is falsy -> skipped
    ...filter...
else:
    names = params                    # returns everything
# any_match("/db_node:db_password", []) -> False, so get_param/set_param/etc. correctly deny
```

The fix matches the siblings: test `params_glob is not None` instead of its truthiness.

## Impact

An operator who sets `params_glob:="[]"` to lock down parameter access still hands the complete parameter-name namespace, across every node, to any unauthenticated client. Parameter names routinely reveal node topology and the presence of credential-style parameters. Values stay protected - the read, write, exists and delete guards are fixed - so this is the enumeration path only.
