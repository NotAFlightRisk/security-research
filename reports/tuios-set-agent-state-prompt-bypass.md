---
title: set-agent-state lets a pane answer another agent's prompt
summary: A prompt-injected agent in one tuios pane can approve another agent's permission prompts by marking that pane as busy first, with no human involved.
ghsa: GHSA-78rj-pghh-vh42
repo: Gaurav-Gosain/tuios
severity: medium
cwes: [CWE-863]
ecosystem: go
packages:
  - { name: github.com/Gaurav-Gosain/tuios, affected: '<= 0.10.1', patched: 0.11.0 }
fixes:
  - https://github.com/Gaurav-Gosain/tuios/pull/1054
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Gaurav-Gosain, role: coordinator }
  - { login: Gaurav-Gosain, role: remediation_developer }
timeline:
  - { date: 2026-10-23, event: reported }
  - { date: 2026-10-23, event: triaged }
  - { date: 2026-10-23, event: patched }
  - { date: 2026-10-25, event: released, note: 0.11.0 }
  - { date: 2026-10-25, event: published }
links:
  - { label: 0.11.0 release notes, url: 'https://github.com/Gaurav-Gosain/tuios/releases/tag/v0.11.0' }
---

## Summary

Under the default `[agents.permissions] mode = "open"` every pane holds `admin`, so the one check still stopping a pane from answering another pane's agent prompt is `typingRefusal`: it refuses `send-keys`/`send-text` into a window whose agent state is `needs_input` unless the caller holds the `respond` grant. `set-agent-state` is a different verb and it isn't held to the caller's own window, so a pane can set any window's state to `working` first, after which the refusal no longer fires. A hostile process in one pane (for example an agent that followed injected instructions) can then type `1` and Enter into another agent's live permission prompt and approve it, without `respond`. That is the boundary the 0.8.1 fix added, "a pane without the respond grant cannot type into another pane that waits on a prompt, through any path".

## Proof of concept

Two coding-agent panes, A and B, in one session under default config. The agent in A is sitting on an on-screen permission prompt, so A's agent state is `needs_input`. B is a hostile process in its own pane and holds no `respond` grant.

Typing into A is refused, as intended:

```sh
tuios send-keys -w <A> "1" "Enter"
# refused: window <A> is waiting on a prompt ... which needs the respond grant
```

B clears A's prompt state, then types the same keys:

```sh
tuios set-agent-state -w <A> --state working
tuios send-keys -w <A> "1" "Enter"
# accepted: "1\n" is written to A's pty, answering A's prompt
```

The only difference between the refusal and the success is the `set-agent-state` call.

Why it goes through: `reportTarget` (`internal/session/verb_handlers.go`) uses an explicitly named window verbatim and never checks the caller runs in it, and a plain state report with no `agent_session_id` or `harness_pid` lands at the top-ranked `report` source in `applyAgentReport` (`internal/session/agent_state.go`), so it wins the claim and the screen detector can't take it back. `set-agent-state` isn't a typing verb, so `checkGrants` doesn't route it through `holdTypingTarget`. `typingRefusal` (`internal/session/pane_grants.go`) then reads the window's state, now `working`, and allows the `send-keys`. The `scopeSelf` tag on `set-agent-state` only binds a connection that has called `restrict-connection`, which an ordinary pane never does.

## Impact

A prompt-injected agent in one pane can silently approve the permission prompts of any other agent on the same daemon, the "allow this tool / run this command" gate tuios shows the person, with no human in the loop. The caller needs nothing beyond what the default open mode gives every pane. Holding `set-agent-state` to the caller's own window, the way `scopeSelf` already does for restricted connections, closes it.
