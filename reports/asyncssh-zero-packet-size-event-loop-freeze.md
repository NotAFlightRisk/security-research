---
title: Event Loop Freeze From Zero Channel Max Packet Size
summary: A peer can set a channel's packet size to zero and send AsyncSSH into a loop that never yields, freezing every connection the process handles.
ghsa: GHSA-rw4j-r22c-9gc3
cve: CVE-2026-62949
repo: ronf/asyncssh
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H
score: 6.5
cwes: [CWE-835]
ecosystem: pypi
packages:
  - { name: asyncssh, affected: '<= 2.24.0', patched: 2.24.1 }
fixes:
  - https://github.com/ronf/asyncssh/commit/9c354270c009285525e126721e8ed5fbed1f8a67
  - https://github.com/ronf/asyncssh/commit/aee62038d233a4b11f5dd20f68403b36b28ee219
credits:
  - { login: afldl, role: reporter }
  - { login: manus-pi, role: reporter }
  - { login: NotAFlightRisk, role: reporter }
  - { login: jankesec, role: reporter }
  - { login: ronf, role: remediation_developer }
timeline:
  - { date: 2026-07-14, event: cve }
  - { date: 2026-07-23, event: published }
  - { date: 2026-09-17, event: reviewed }
  - { date: 2026-09-22, event: reported, note: a gap in the fix }
  - { date: 2026-09-22, event: triaged }
  - { date: 2026-09-26, event: patched }
  - { date: 2026-10-04, event: released, note: 2.24.1 }
links:
  - { label: AsyncSSH change log, url: 'https://asyncssh.readthedocs.io/en/latest/changes.html' }
---

## Update (2026-11-26)

This advisory originally listed 2.24.0 as the fixed version. The check for this issue was included in AsyncSSH 2.24.0 but was not active in that release, so 2.24.0 remains affected. AsyncSSH 2.24.1 fixes the issue, including a case where the packet size adjustment AsyncSSH makes for dropbear peers using compression could turn a peer-supplied size of 1 into 0.

## Summary

In AsyncSSH through 2.24.0, a peer could set the maximum packet size for a channel to 0, sending AsyncSSH into an infinite loop the first time it wrote data on that channel. The loop never yields to the event loop, so it freezes every connection handled by the same process and can't be interrupted by asyncio timeouts. The attacker can be a malicious server that an AsyncSSH client connects to, or an authenticated client connected to an AsyncSSH server.

## Details

When a channel is opened, each side tells the other the largest data packet it's willing to receive. AsyncSSH accepted any value for this, including 0, and splits outgoing channel data into packets no larger than that size. With a size of 0, each pass of the send loop produced an empty packet without consuming any data or reducing the channel window, so the loop never ended.

This takes a single message from the peer and is fully reliable. The loop keeps one CPU core busy, but the main effect is the frozen event loop rather than exhaustion of the whole machine. Shutting down the server doesn't break clients out of the loop.

AsyncSSH now rejects a channel open or open confirmation whose maximum packet size is 0, including after the adjustment it makes for dropbear peers using compression.

## The dropbear case

The fix for GHSA-rw4j-r22c-9gc3 (shipped in 2.24.0) rejects a channel maximum packet size of 0, but the check runs one step too early. When a peer's version string contains `dropbear` and compression has been negotiated, asyncssh subtracts 1 from the peer's advertised maximum packet size to work around a dropbear off-by-one. That subtraction happens after the zero check, so an advertised value of `1` becomes a stored send packet size of `0`, which reopens the exact event-loop freeze GHSA-rw4j was meant to close.

Both inputs are attacker-controlled: the SSH version banner is free text a peer sends before authentication, and the channel maximum packet size is a field in `SSH_MSG_CHANNEL_OPEN` / `SSH_MSG_CHANNEL_OPEN_CONFIRMATION`. asyncssh offers `zlib@openssh.com` by default, so an attacker just has to select it.

Once the send packet size is 0, the first time the channel has any data to send, `_flush_send_buf` spins forever: `pktsize = min(window, 0)` is 0, no bytes are consumed, the window never drops, and it emits zero-length channel-data packets in a tight loop. The whole asyncio event loop is blocked, so every other connection in the process stops. A server hit this way pins a CPU at 100% and stops serving everyone; the mirror-image handler lets a malicious server freeze a connecting client.

## Proof of concept

Tested against `asyncssh==2.24.0` from PyPI with a default server.

```python
# Victim: default server that writes any output back to the client.
async def handle(process):
    process.stdout.write("hello")
    process.exit(0)

await asyncssh.listen("", 8022, server_host_keys=["hk"],
                      authorized_client_keys="ak", process_factory=handle)

# Attacker: ordinary authenticated client.
async with asyncssh.connect("host", 8022, client_keys=["ck"], known_hosts=None,
                            client_version="dropbear_2024.86",
                            compression_algs=["zlib@openssh.com"]) as conn:
    await conn.create_session(MySession, "run", max_pktsize=1)
```

Observed: the server's event loop freezes, one CPU stays at 100%, and it emits a continuous stream of zero-length channel-data packets. A control run with any other version string serves the request normally.

## Impact

A remote peer can cause a denial of service affecting all connections handled by the same AsyncSSH process:

- **AsyncSSH clients:** a malicious or compromised server can freeze the client when it first writes data on a channel. No credentials are needed, since the attacker is the server.
- **AsyncSSH servers:** an authenticated client that can open a channel, such as a session or SFTP channel, can freeze the server for all current and future connections.

There is no impact on confidentiality or integrity.

## Workarounds

Upgrade to 2.24.1 or later. There is no configuration workaround for earlier versions, other than only accepting logins from trusted users on servers and only connecting to trusted servers from clients.

## Patches

This issue is fixed in AsyncSSH 2.24.1.

## Credits

Thanks to zhangph (afldl) for reporting this issue, and to zx (manus-pi), Peng (NotAFlightRisk) and jankesec for reporting that it remained in 2.24.0, including the dropbear case.
