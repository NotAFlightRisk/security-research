---
title: Local clipboard leaked to the server via OSC 52
summary: Any server you open a terminal to in electerm can read your local clipboard with one escape sequence, so whatever you last copied, often a password, goes straight to it.
ghsa: GHSA-wv8h-9mm4-9h33
repo: electerm/electerm
severity: medium
cwes: [CWE-200]
ecosystem: apps
packages:
  - { name: electerm, affected: '>= 3.15.28, <= 5.8.0', patched: '> 5.8.0' }
fixes:
  - https://github.com/electerm/electerm/commit/d82ca096dbf56c75537bbe278ada3bc5b04f660a
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: zxdong262, role: remediation_developer }
timeline:
  - { date: 2026-10-31, event: reported }
  - { date: 2026-10-31, event: patched }
  - { date: 2026-10-31, event: published }
  - { date: 2026-11-07, event: released, note: 5.9.0 }
links:
  - { label: 5.9.0 release notes, url: 'https://github.com/electerm/electerm/releases/tag/v5.9.0' }
---

## Summary

electerm loads an OSC 52 clipboard addon on every terminal, and it answers clipboard read requests as well as writes. A server you have a terminal open to can send the escape sequence `ESC ] 52 ; c ; ? BEL` in its output, and electerm reads your local system clipboard and sends it back over the session, base64-encoded. The clipboard routinely holds passwords, key passphrases and API tokens, so any malicious or compromised SSH/telnet/serial endpoint can lift them with no prompt and no user action.

## Proof of concept

From a server the user has a terminal open to, write the bytes `\033]52;c;?\007` (for example `printf '\033]52;c;?\007'`). electerm reads the clipboard and writes `\033]52;c;<base64>\007` back as terminal input, which the server reads from its PTY and decodes. Nothing gates it, and the server can poll on a timer.

The addon loads on every terminal (term-init.js:88-89). Its handler treats a payload of `?` as a read request (osc52-addon.js:75) and calls `window.pre.readClipboard()` (osc52-addon.js:90), which runs the Electron `clipboard.readText()` in the main process (pre.js:16, ipc-sync.js:50-51). It then base64-encodes the result and sends it to the server through the attach addon's socket writer (osc52-addon.js:120-124, wired in term-attach.js:26-27). The custom attach addon only intercepts OSC 633, so OSC 52 reaches this handler, and no setting controls the read path.

## Impact

Any endpoint the user opens a terminal to, including a shared bastion or a jump host an attacker has a foothold on, can read the local system clipboard without interaction and recover whatever the user last copied, often credentials. Most terminals disable or prompt on OSC 52 read for this reason; the write half, pasting into the clipboard, is the part TUI apps actually use. Answering only write requests, or putting read behind an off-by-default option, closes it.

fixed in d82ca096dbf56c75537bbe278ada3bc5b04f660a
