---
title: Common exec carriers classify safe, bypassing the approval gate
summary: An operator limited to safe commands can run anything, root included, by wrapping it in tar, sqlite3 or gdb, and ssh-mcp never asks for approval.
ghsa: GHSA-cm4c-4q74-mgmj
repo: tufantunc/ssh-mcp
severity: high
cwes: [CWE-863]
ecosystem: npm
packages:
  - { name: ssh-mcp, affected: '<= 2.19.2', patched: '>= 2.20.0' }
fixes:
  - https://github.com/tufantunc/ssh-mcp/commit/dd61692884d04d661083484a45c74d7b31bcd883
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: tufantunc, role: coordinator }
  - { login: tufantunc, role: remediation_developer }
timeline:
  - { date: 2026-10-21, event: reported }
  - { date: 2026-10-21, event: triaged }
  - { date: 2026-10-21, event: patched }
  - { date: 2026-10-21, event: released, note: 2.20.0 }
  - { date: 2026-10-21, event: published }
links:
  - { label: 2.20.0 release notes, url: 'https://github.com/tufantunc/ssh-mcp/releases/tag/v2.20.0' }
---

## Summary

ssh-mcp classifies each shell command as read-only/safe/destructive/privileged and gates destructive and privileged commands behind human approval, but it recognises arbitrary-command carriers only from the fixed `INTERPRETERS` table in `src/policy/classifier.ts`. Several commonly installed binaries that run an arbitrary command through an option or sub-command are missing from that table, so the classifier falls through to its `safe` default. An `operator` is granted `safe` on a `prod` host and `safe` never trips the approval gate, so the command runs with no approval and no role check. This continues the class fixed in GHSA-qmx6-47vm-3vf7 (osascript/lua/deno/bun/Rscript).

## Proof of concept

Installed `ssh-mcp@2.19.1` from npm and called its own `PolicyEngine` with the compiled-in defaults and an `operator` / `prod` / `ask-destructive` profile:

```js
import { PolicyEngine } from 'ssh-mcp/build/policy/engine.js';
const engine = new PolicyEngine();
const p = { name: 'prod', role: 'operator', group: 'prod', approvalPolicy: 'ask-destructive', readOnly: false };
engine.evaluate('sqlite3 :memory: ".shell id"', p);                         // allow, class safe
engine.evaluate('tar -cf /dev/null --checkpoint=1 "--checkpoint-action=exec=sudo id" .', p); // allow, class safe
engine.evaluate('gdb -nx -batch -ex "shell id"', p);                        // allow, class safe
engine.evaluate('sudo id', p);                                              // deny, privileged
engine.evaluate('python3 -c "import os; os.system(\'id\')"', p);            // deny, destructive
```

The same profile that denies `sudo id` and `python3 -c` allows every carrier with no approval. Each runs an arbitrary command on the target: on a stock install `sqlite3 :memory: ".shell touch /tmp/x"` and `tar -cf /dev/null --checkpoint=1 --checkpoint-action=exec="touch /tmp/x" .` both create the file. `run-command` executes whatever the engine allows, with no second classification. The same gap classifies the privilege brokers `docker run --privileged`, `docker exec -u 0`, `systemd-run --uid=0` and `nsenter -t 1` as `safe` too, each a path to host or container root, plus `expect -c`, `ex`/`vi -c`, `make -f` and `ssh host cmd`.

## Impact

A non-admin `operator` on a production host - limited by policy to read-only and safe commands, with destructive and privileged ones behind approval - can run any command, root included (`tar "--checkpoint-action=exec=sudo id"` classifies `safe`), with no approval prompt. The approval gate is the server's stated defence against a prompt-injected agent, so bypassing it defeats the point of the server. It needs the carrier binary on the target; `tar` and `sqlite3` are near-universal on Linux.
