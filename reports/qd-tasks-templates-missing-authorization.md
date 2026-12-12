---
title: Missing authorization lets any user modify other users' tasks
summary: Any registered user can reschedule or switch on someone else's tasks, delete their run logs and relabel their templates, because some endpoints never check who owns them.
ghsa: GHSA-97fm-c9cp-h35r
repo: qd-today/qd
severity: medium
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: qd-today/qd, affected: '<= 20261108', patched: '20261206' }
fixes:
  - https://github.com/qd-today/qd/commit/6e00ab1a714fec5350c9d4dbbfa8a3a6b5697f53
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: a76yyyy, role: remediation_developer }
  - { login: a76yyyy, role: coordinator }
timeline:
  - { date: 2026-11-12, event: reported }
  - { date: 2026-11-29, event: triaged }
  - { date: 2026-11-30, event: patched }
  - { date: 2026-12-06, event: released, note: '20261206' }
  - { date: 2026-12-06, event: published }
links:
  - { label: 20261206 release notes, url: 'https://github.com/qd-today/qd/releases/tag/20261206' }
---

## Summary

Several task and template endpoints require a login but never check who owns the object named in the URL, so any logged-in user can act on another user's tasks and templates by their numeric id. The useful ones re-enable and reschedule a disabled task, delete a task's run logs, and relabel tasks and templates. Registration is open by default (`regEn=1`, no email verification), so an attacker only needs an ordinary account.

## Proof of concept

On `qdtoday/qd:lite-latest` (version 20261108) with the default SQLite setup I registered three accounts through `/register`: the first becomes admin, the other two are ordinary users. The victim created template 1 and task 1 and disabled the task. Everything below runs from the attacker's own session:

```
# Re-enable and reschedule the victim's disabled task:
curl -b attacker.cookies -X POST http://HOST/task/1/settime \
     -d sw=true -d mode=ontime -d time=00:00:00 -d date=2030-01-01

# Relabel the victim's task and template:
curl -b attacker.cookies -X POST http://HOST/task/1/group -d New_group=x
curl -b attacker.cookies -X POST http://HOST/tpl/1/group  -d New_group=x

# Delete the victim's task run logs:
curl -b attacker.cookies -X POST http://HOST/task/1/log/del -d day=0
```

After the first request the victim's task went from `disabled=1` to `disabled=0` and its `next` run time moved to the attacker's date, checked straight from the database. The owner id didn't change, so this is one user acting on another's task.

## Details

The model in `web/handlers/base.py` is sound: objects carry a `userid` and `check_permission(obj, mode)` raises when the caller isn't the owner. Edit, delete, run and disable all call it. These don't, and act anyway:

- `task.py` `TaskSetTimeHandler.post` writes `disabled`, `newontime` and `next`, while its own `get` checks write permission first.
- `task.py` `TaskLogDelHandler.post` deletes the task's logs, while its own `get` checks first.
- `task.py` `TaskGroupHandler` (get and post) reads and writes the task group label.
- `tpl.py` `TPLGroupHandler` (get and post) reads and writes the template group label.
- `task.py` `TasksDelHandler.post` checks each id in its `Del` branch but not in its `setGroup` branch.

## Impact

On the shared multi-user instances this project is built for (public template library, per-user roles, template sharing), any self-registered user can disrupt another user's scheduled automation and wipe its run history. That's a cross-account integrity and availability problem reachable with nothing but an ordinary account.
