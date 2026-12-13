---
title: Over-long control-port responses leak uninitialised stack memory
summary: One over-long command to ser2net's control port gets back about 1,500 bytes of uninitialised stack memory, and the port has no login of its own.
ghsa: GHSA-5f5v-7fm8-hc26
repo: cminyard/ser2net
severity: medium
cwes: [CWE-125, CWE-908]
ecosystem: self-hosted
packages:
  - { name: cminyard/ser2net, affected: '<= 4.6.10', patched: 4.6.11 }
fixes:
  - https://github.com/cminyard/ser2net/commit/f87ea1bcb722f18390bcaab5cf748d169fc56d8c
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: cminyard, role: remediation_developer }
  - { login: NotAFlightRisk, role: remediation_verifier }
  - { login: cminyard, role: coordinator }
timeline:
  - { date: 2026-12-08, event: reported }
  - { date: 2026-12-08, event: triaged }
  - { date: 2026-12-08, event: patched }
  - { date: 2026-12-09, event: released, note: 4.6.11 }
  - { date: 2026-12-09, event: published }
links:
  - { label: 4.6.11 release, url: 'https://github.com/cminyard/ser2net/releases/tag/v4.6.11' }
---

## Summary

Every response field the control/admin interface sends goes through `controller_voutputf` (controller.c), which formats into a 512-byte-capped stack buffer with `vsnprintf` and then uses the `vsnprintf` return value as the number of bytes to copy. `vsnprintf` returns the length the output *would* have had, not the length it wrote, so a response longer than 511 bytes makes `controller_raw_output` `memcpy` past the written region and send uninitialised stack memory to the connected client. A client on an open control port triggers this with one over-long command.

## Details

`controller_voutputf` (controller.c:302) does `rv = vsnprintf(buffer, sizeof(buffer) / 2, str, ap)` where `buffer` is `char[1024]`, so the cap is 512 and at most 511 bytes are written. `rv` is the full would-have-been length. The `%d`/`%lu` branch (:304) and the non-YAML string branch (:309) pass `rv` straight to `controller_output`, which hands it to `controller_raw_output` (:267), which `memcpy`s `count == rv` bytes (:203/:223/:242) into the output buffer and `gensio_write`s them to the client. For `rv > 511` the copy reads bytes 512..rv-1 (uninitialised stack next to `buffer` and the neighbouring `buffer2[2050]`) and ships them. The YAML string branch (:306) does it right: `expand_quotes` re-measures the actual bytes and that length is used.

## Proof of concept

A fresh control connection starts in text mode (`cntlr->yaml` is false). Send one ~2000-byte token with no spaces, then a newline:

```python
import socket, time
s = socket.create_connection(("127.0.0.1", 3334))
s.sendall(b"A" * 2000 + b"\r\n")
time.sleep(0.3)
print(len(s.recv(65536)), "bytes returned")
```

`process_input_line` strtok's the line into `cmd` and `process_command` falls through to `controller_outputf(cntlr, "error", "Unknown command - %s", cmd)` (controller.c:533). `vsnprintf` writes 511 bytes and returns ~2018, so the client receives ~2027 bytes: the first ~511 are the echoed command, the remaining ~1500 are uninitialised stack. The same mismatch fires for every over-long `%s` field, e.g. `setporttimeout <2000-char-portspec> 1` (portinfo.c:361). Input is capped at 2048 bytes (`INBUF_SIZE`), so the read stays within the `buffer`+`buffer2` region: a reliable disclosure, not a crash.

## Impact

A client that can reach an open control interface reads uninitialised stack memory: leaked pointers weaken ASLR, and residue from earlier commands and their responses can expose prior data. ser2net puts no authentication of its own on the control port, so a plain `tcp` control accepter is reachable pre-authentication, the same exposure assumed by GHSA-mc87-h323-gqh5. This is a distinct root cause from that one: a length-handling bug, not a format string. Copying `strlen(buffer)` instead of the `vsnprintf` return value fixes it.
