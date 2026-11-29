---
title: 'Crafted transaction ID crashes a Freenet node''s network loop'
summary: One crafted message from any peer panics a Freenet node's network loop, so it stops handling peer traffic until someone restarts it.
ghsa: GHSA-73m6-r9g2-8gxc
repo: freenet/freenet-core
severity: high
cwes: [CWE-617]
ecosystem: crates-io
packages:
  - { name: freenet, affected: '<= 0.2.156', patched: 0.2.157 }
fixes:
  - https://github.com/freenet/freenet-core/pull/6219
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: sanity, role: remediation_developer }
timeline:
  - { date: 2026-10-29, event: reported }
  - { date: 2026-11-13, event: patched }
  - { date: 2026-11-14, event: released, note: 0.2.157 }
  - { date: 2026-11-25, event: published }
links:
  - { label: 0.2.157 release notes, url: 'https://github.com/freenet/freenet-core/releases/tag/v0.2.157' }
---

## Summary

A `NetMessage` from a peer carries a `Transaction` whose ID is deserialized straight off the wire, and `Transaction::transaction_type()` calls `.expect()` on the low byte of that ID with no fallback. A peer who sends one well-formed message whose transaction-ID low byte is not one of the five valid operation types triggers that panic. At the node's default log level the panic fires on the single shared network event loop, so the node stops handling peer traffic until it is restarted.

## Proof of concept

`Transaction` derives `Deserialize` over `{ id: Ulid, parent: Option<Ulid> }` (message.rs:34), and `transaction_type()` reads the type from the ID:

```
let id_byte = (self.id.0 & 0xFFu128) as u8;
TransactionType::try_from(id_byte).expect("Transaction ID contains invalid type byte; ...")
```

`TransactionType::try_from` only accepts `0..=4` (message.rs:242); any other value returns `Err`, so `.expect()` panics. The type byte is never checked against the message variant, and nothing validates it on receipt, so a peer writing the wire bytes by hand controls it.

What a peer does:

1. Connect and complete the transport handshake. Gateways accept connections from any peer, so this needs no credentials.
2. Send one `NetMessage` for a normal operation (Put/Get/Subscribe/Connect/Update) whose transaction-ID low byte is `>= 5`. `decode_msg` deserializes it with bincode and never inspects the type byte (p2p_protoc.rs:3825).
3. The event loop reaches `process_message`, which builds `tracing::info_span!("process_network_message", tx_type = %msg.id().transaction_type())` (dispatch.rs:141), on the event-loop task, before the per-message task is spawned. `info_span!` survives the crate's `release_max_level_info` setting, and a release node defaults to INFO (`init_tracer`, tracer.rs:611), so the field is evaluated and `transaction_type()` panics.

## Impact

The panic unwinds the shared event-loop task that reads and dispatches every peer connection, so after one crafted message the node stops processing peer traffic until it is restarted. Nothing beyond a transport connection is required.

The same byte also reaches `.expect()` on the per-message result path (`report_result`, node.rs:1057) and the forwarding path (`OpManager::sending_transaction`, op_state_manager.rs:1887), so a relaying node aborts its handling of a crafted transaction regardless of log level. A node run at `RUST_LOG=warn` or above dodges the event-loop crash but still panics the per-message task.

## Patches

Fixed in 0.2.157 (freenet/freenet-core#6219): the transaction type is validated when a message is decoded, so a message whose transaction ID carries an invalid type byte is rejected before any of the paths above run. Upgrade to 0.2.157 or later. Running at `RUST_LOG=warn` or above avoids only the event-loop panic, not the per-message one, so upgrading is the fix.
