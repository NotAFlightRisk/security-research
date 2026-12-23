---
title: Missing authorization on security-remediation API endpoints
summary: Any account that can log in to replication-manager, even a read-only one, can drop database users, change the config and restart the servers on every cluster.
ghsa: GHSA-5g39-8fxq-2f4v
repo: signal18/replication-manager
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H
score: 8.1
cwes: [CWE-862]
ecosystem: go
packages:
  - { name: github.com/signal18/replication-manager, affected: '>= 3.1.24, < 3.1.54', patched: 3.1.54 }
  - { name: github.com/signal18/replication-manager, affected: '>= 4.0.0, < 4.0.1', patched: 4.0.1 }
fixes:
  - https://github.com/signal18/replication-manager/commit/d0498905b36116411d57adec827337fd780f3887
  - https://github.com/signal18/replication-manager/commit/442dddea5ea6a7895cb9f07613db1f57a71a3002
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: svaroqui, role: remediation_developer }
  - { login: svaroqui, role: coordinator }
timeline:
  - { date: 2026-12-04, event: reported }
  - { date: 2026-12-11, event: patched }
  - { date: 2026-12-11, event: released, note: 4.0.1 }
  - { date: 2026-12-11, event: published }
  - { date: 2026-12-12, event: released, note: 3.1.54 }
links:
  - { label: 4.0.1 release notes, url: 'https://github.com/signal18/replication-manager/releases/tag/v4.0.1' }
  - { label: 3.1.54 release notes, url: 'https://github.com/signal18/replication-manager/releases/tag/v3.1.54' }
---

## Summary

The cluster security-remediation endpoints `POST /api/clusters/{clusterName}/security/apply-fix` and `POST /api/clusters/{clusterName}/security/fix-state/{errKey}` run destructive database and configuration operations without checking the caller's grants. Every other state-changing cluster handler calls `IsValidClusterACL` before acting; these two, and the companion `GET .../security/remediation-plan`, call only `getClusterByName` and then execute. So any authenticated principal, including a user whose only role is the auto-assigned `Visitor` (no action grants) and one who isn't a member of the target cluster, can drop database accounts, change and redeploy compliance configuration, install server plugins and trigger a rolling restart on any cluster.

## Details

Protected API routes are wrapped only in `validateTokenMiddleware` (server/api.go:1962), which authenticates a JWT or user-issued API token and then calls the handler; it does no authorization. Each handler is meant to do that itself by calling `repman.IsValidClusterACL(r, cluster)` (server/api.go:677), which enforces the per-cluster grant for that principal. The done-right sibling `handlerMuxAddTag` (server/api_cluster.go:6717) is the pattern: it calls `IsValidClusterACL` and returns 403 before `mycluster.AddDBTag(...)`. The three security handlers skip that call (server/api_cluster.go:11347, :11400, :11310) and their routes register with only `validateTokenMiddleware` (server/api_cluster.go:1158-1169).

The reachable operations are destructive. `handlerMuxSecurityFixState` calls `cluster.FixSecState(errKey, tag)` (cluster/cluster_sec_fix.go:438): `SEC0107` drops every anonymous account on every server (`fixAnonUsers`, `DROP USER`), `SEC0100` locks accounts, `SEC0109`-`SEC0111` add the `keyfileencrypt` tag and launch a cluster-wide rolling restart, and `SEC0113`-`SEC0117` run `INSTALL SONAME` password plugins. `handlerMuxSecurityApplyFix` calls `cluster.ApplyRemediationTag(action, tag)` (cluster/cluster_sec_fix.go:393) with an attacker-chosen `action` (`add_tag`/`drop_tag`) and `tag`, so it adds or drops any compliance or config tag, which deploys the compliance `.cnf` to all servers and runs its embedded SQL. That bypasses the `db-config-flag` grant the normal tag path enforces, for example to drop a hardening tag.

## Proof of concept

With any valid low-privilege account (a monitoring or read-only user, or any user that resolves to the default `Visitor` role):

```
TOKEN=$(curl -sk -X POST https://repman:10005/api/login \
  -d '{"username":"viewer","password":"viewer"}' | jq -r .token)

# Drop every anonymous DB account on every server of an arbitrary cluster:
curl -sk -X POST https://repman:10005/api/clusters/<cluster>/security/fix-state/SEC0107 \
  -H "Authorization: Bearer $TOKEN"

# Add or drop an arbitrary compliance/config tag, redeployed to all servers:
curl -sk -X POST https://repman:10005/api/clusters/<cluster>/security/apply-fix \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"action":"drop_tag","tag":"keyfileencrypt"}'

# Trigger a cluster-wide rolling restart:
curl -sk -X POST https://repman:10005/api/clusters/<cluster>/security/fix-state/SEC0109 \
  -H "Authorization: Bearer $TOKEN"
```

Each returns `{"status":"ok"}` and performs the action. The `viewer` account holds no grant for these operations and need not belong to `<cluster>`.

## Impact

A privilege escalation across the RBAC boundary: any account that can log in, whatever its role, gets cluster-administrator remediation powers on any cluster, with both integrity and availability impact on the managed database. The one precondition is a valid low-privilege account, which is the normal situation for a tool with multi-user roles. `GET .../security/remediation-plan` leaks the cluster's security posture and suggested config to the same callers.

## Patches

Fixed in 4.0.1 and 3.1.54. All three routes now check the cluster ACL, like the ones around them do. Reading the remediation plan needs `db-show-variables` or `cluster-settings`, a tag fix needs `db-config-flag`, and a state fix needs `cluster-settings`.
