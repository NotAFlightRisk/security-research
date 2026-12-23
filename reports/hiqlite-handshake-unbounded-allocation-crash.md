---
title: Unauthenticated remote crash via unbounded allocation in handshake
summary: Anyone who can reach a hiqlite node can crash it with one 16-byte message, no password needed, and doing the same to every node takes the whole cluster down.
ghsa: GHSA-xcwg-5rf7-gm2q
repo: sebadob/hiqlite
severity: medium
cwes: [CWE-770]
ecosystem: crates-io
packages:
  - { name: hiqlite, affected: '<= 0.16.0', patched: 0.17.0 }
fixes:
  - https://github.com/sebadob/hiqlite/pull/401
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: sebadob, role: remediation_developer }
  - { login: sebadob, role: coordinator }
timeline:
  - { date: 2026-11-16, event: reported }
  - { date: 2026-11-16, event: triaged }
  - { date: 2026-11-20, event: patched }
  - { date: 2026-11-30, event: released, note: 0.17.0 }
  - { date: 2026-12-15, event: published }
links:
  - { label: 0.17.0 release notes, url: 'https://github.com/sebadob/hiqlite/releases/tag/v0.17.0' }
---

## Summary

A hiqlite node can be crashed by any client that can open a connection to it, before any authentication. The secret handshake deserialises the client's first WebSocket frame with an unbounded bincode configuration, so a small frame that declares a huge byte-vector length makes the server call `Vec::with_capacity` with that length and abort when the allocation fails. Both network listeners bind `0.0.0.0` by default, so a ~16-byte frame is enough to drop a node, and repeating it against each node drops the whole cluster.

## Proof of concept

Reach any of the WebSocket endpoints on a default node (`/stream/sqlite`, `/stream/cache`, `/listen`) and complete the ordinary HTTP upgrade. The server sends its `Challenge` and then reads one frame and decodes it as a `ChallengeResponse` before checking the secret (`network/handshake.rs:64-68`). `ChallengeResponse` is `{ node_id: u64, challenge: Vec<u8>, response: Vec<u8> }` (`network/challenge_response.rs:30-33`), and under the `legacy()` config the encoding is `node_id` (8 bytes) followed by each vector's 8-byte length prefix.

Send a binary frame whose payload is 16 bytes: 8 arbitrary bytes for `node_id`, then an 8-byte little-endian length of `0x0010000000000000` (2^52) for `challenge`. The frame itself is tiny, so the WebSocket layer accepts it and hands the bytes to the decoder. Decoding `challenge` reads that length and calls `Vec::<u8>::with_capacity(2^52)` before reading any payload; the request for petabytes of memory cannot be satisfied, so `handle_alloc_error` aborts the process. No valid secret, file handle, or prior state is needed.

## Details

`helpers::deserialize` decodes with `bincode_next::config::legacy()` (`helpers.rs:50-51`), which sets no byte limit. In that mode bincode's container read is a no-op (`claim_container_read` returns `Ok(())` without checking the length against the remaining input), and the `Vec<u8>` decoder then calls `Vec::with_capacity(len)` with the attacker-controlled `len` before reading the bytes. The length is a field inside the frame, independent of the frame's own size, so a frame well under any WebSocket size limit still drives an arbitrary allocation. The decode at `handshake.rs:68` runs before `verify` at `:69`, so this is pre-authentication on every listener that mounts the handshake (`network/api.rs`, `network/raft_server.rs`, `server/proxy/stream.rs`).

## Impact

Any unauthenticated network client can abort a node in one short message, and repeat it, so a reachable cluster can be kept down for as long as the attacker chooses. These endpoints are on and bound to all interfaces out of the box.

## Suggested fix

Decode untrusted network input with a bounded configuration, e.g. `config::legacy().with_limit::<N>()` for a small `N`, at least on the pre-authentication handshake path.

## Patches

Fixed in 0.17.0. Every handshake message is now a fixed size and gets parsed by hand rather than by bincode, so a client has no length to lie about.
