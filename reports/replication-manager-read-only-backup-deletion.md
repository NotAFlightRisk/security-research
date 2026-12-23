---
title: Read-only backup grant can delete cluster backups
summary: Someone who's only been allowed to look at a cluster's backups in replication-manager can delete them for good, because the read-only grant passes the delete check too.
ghsa: GHSA-jpj5-vrcx-2c5w
repo: signal18/replication-manager
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H
score: 8.1
cwes: [CWE-863]
ecosystem: go
packages:
  - { name: github.com/signal18/replication-manager, affected: '>= 3.1.18, < 4.0.1', patched: 4.0.1 }
fixes:
  - https://github.com/signal18/replication-manager/commit/0c9dc7bac59e75e44821e3fe01f2fd73d6fce655
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: svaroqui, role: remediation_developer }
  - { login: svaroqui, role: coordinator }
timeline:
  - { date: 2026-11-02, event: reported }
  - { date: 2026-12-11, event: patched }
  - { date: 2026-12-11, event: released, note: 4.0.1 }
  - { date: 2026-12-11, event: published }
links:
  - { label: 4.0.1 release notes, url: 'https://github.com/signal18/replication-manager/releases/tag/v4.0.1' }
---

## Summary

`GET /api/clusters/{clusterName}/backups/{backupID}/delete` only checks the URL ACL table, and that table lets the read-only `cluster-show-backups` grant through. So a user given that grant just to view backups can permanently delete any local backup in a cluster they can see, without the `db-backup` grant that the other backup write actions all require.

## Proof of concept

Authorization runs through `IsValidClusterACL` --> `IsURLPassACL` --> `matchACLRules`, against the substring rules in `cluster/cluster_acl_rules.go`.

Two rules match the delete path: `"/backups/"` (needs `db-backup`) and the bare `"/backups"` list rule (needs only `cluster-show-backups`).

`matchACLRules` sorts the matches longest-first and returns true on the first rule the user satisfies, without stopping when a more specific rule denies. So when `db-backup` is missing it falls back to `"/backups"`, and `cluster-show-backups` passes.

`handlerMuxClusterBackupDelete` in `server/api_cluster.go` trusts that result and checks nothing else, then `DeleteBackupByID` runs `os.RemoveAll` on the backup files and drops the metadata row.

The other backup write handlers don't have this gap: `handlerMuxClusterBackupUnregister`, `...Archive`, `...Register` and `...Discover` each add an explicit `u.Grants[config.GrantDBBackup]` check after the ACL call. Delete and reconcile don't.

A user holding only `cluster-show-backups` runs:

```
curl "https://repman:10005/api/clusters/mycluster/backups/5/delete" -H "Authorization: Bearer $JWT"
```

and backup 5 is gone. Backup ids are small sequential integers, so finding a live one takes a couple of tries.

## Impact

A user meant only to view a cluster's backups can delete them, with no extra grant and no other interaction, and the local copy isn't recoverable. The explicit `db-backup` check that guards the other backup write endpoints is just missing on delete.

## Patches

Fixed in 4.0.1. If a backup write path (delete, reconcile, verify, register, unregister or archive) refuses you, that's now final, so it no longer falls back to the shorter read-only rule.
