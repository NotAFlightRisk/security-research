---
title: Local root via command injection in cipi-app-notify
summary: Any app's own Linux user on a Cipi server can run commands as root through a sudo helper, so one hacked or hostile app gets the whole server and every other app on it.
ghsa: GHSA-j65g-cqgc-43fr
repo: cipi-sh/cipi
severity: high
cwes: [CWE-78]
ecosystem: self-hosted
packages:
  - { name: cipi-sh/cipi, affected: '<= 5.8.5', patched: 5.9.0 }
fixes:
  - https://github.com/cipi-sh/cipi/commit/ec28f17c60051052eb443ec67db4d1fd927543b3
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: andreapollastri, role: remediation_developer }
timeline:
  - { date: 2026-10-30, event: reported }
  - { date: 2026-11-16, event: patched }
  - { date: 2026-11-16, event: released, note: 5.9.0 }
  - { date: 2026-11-16, event: published }
links:
  - { label: 5.9.0 release notes, url: 'https://github.com/cipi-sh/cipi/releases/tag/5.9.0' }
---

## Summary

Cipi grants every per-app Linux user passwordless sudo to run `cipi-app-notify` as root, and that script feeds its `exit_code` argument to the bash arithmetic operator `-eq`, so a crafted argument runs arbitrary commands as root. A compromised or hostile app escapes its own user to full root, defeating Cipi's per-app isolation.

## Proof of concept

On every `cipi app create`, Cipi writes `/etc/sudoers.d/cipi-<app_user>` with the rule `<app_user> ALL=(root) NOPASSWD: /usr/local/bin/cipi-app-notify <app_user> *` (lib/app.sh:624), so the app's own Linux user may run the helper as root with any trailing arguments.

`cipi-app-notify.sh` takes the third argument as `EXIT_CODE` (:10) and, for a non-success label, runs `[[ "$EXIT_CODE" -eq 0 ]]` (:19). The `-eq` operator evaluates its operand as a bash arithmetic expression, and arithmetic evaluation evaluates array subscripts, including command substitutions inside them. `set -uo pipefail` (:8) does not stop it when the subscript indexes an already-set array.

As any app user:

```
sudo /usr/local/bin/cipi-app-notify myapp deploy 'BASH_VERSINFO[$(id > /tmp/pwned)]'
```

The `$( )` runs as root. Reproduced under bash 5.3.9 with a copy of lines 8-19: the command inside the subscript executes and the file appears.

## Impact

Local privilege escalation from an unprivileged per-app account to root, which is exactly the boundary Cipi advertises (each app under its own user, a compromise in one app cannot touch others). It hands a popped or hostile app the whole server: every other tenant, the database, SSH keys and the vault master key. Validating the argument as an integer before the comparison, for example `[[ $EXIT_CODE =~ ^[0-9]+$ ]]`, closes it.
