---
title: Cross-tenant team join via /o/accept_invite
summary: Any logged-in user can add themselves to any other team as a manager with one forged request, then read and change all of that team's chats, documents and API keys.
ghsa: GHSA-m4c5-8377-wwp7
repo: bionic-gpt/bionic-gpt
severity: high
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: bionic-gpt/bionic-gpt, affected: '<= 1.13.7', patched: 1.13.8 }
fixes:
  - https://github.com/bionic-gpt/bionic-gpt/commit/e27f4c374b6e7b5a0df111c6fa496a61eb9caeec
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: tiswas247, role: remediation_developer }
timeline:
  - { date: 2026-11-16, event: reported }
  - { date: 2026-11-17, event: triaged }
  - { date: 2026-11-17, event: patched }
  - { date: 2026-11-17, event: released, note: 1.13.8 }
  - { date: 2026-11-17, event: published }
links:
  - { label: 1.13.8 release notes, url: 'https://github.com/bionic-gpt/bionic-gpt/releases/tag/v1.13.8' }
---

## Summary

`POST /o/accept_invite` adds the authenticated caller to any team of their choosing, with roles of their choosing, without checking that the invitation was issued to them or belongs to that team. Any logged-in user can join any other team as a TeamManager and then read and write all of that team's data.

## Details

The handler `accept_invite` (`crates/web-server/handlers/teams/accept_invite.rs`) takes `new_team_id` and `invite_id` from the request body, loads the invitation by id alone, and inserts the caller into `new_team_id` with that invitation's roles:

```rust
let invitation = queries::invitations::get_invitation_by_id()
    .bind(&transaction, &accept_invite.invite_id)   // any invitation id
    .one().await?;
queries::teams::add_user_to_team()
    .bind(&transaction, &user_id,                   // the caller
          &accept_invite.new_team_id,               // client-supplied team
          &invitation.roles).await?;                // roles from that invitation
```

`get_invitation_by_id` is `SELECT ... WHERE id = :invite_id` with no scope, and `add_user_to_team` is an unconditional `INSERT INTO iam.team_users`. Nothing checks that `invitation.email` matches the caller, nothing checks a verifier, and nothing checks that `invitation.team_id == new_team_id`. The route has no `team_id` path segment, so the per-team membership check that `/o/{team_id}/...` routes run never applies here; a valid session is the only requirement.

The safe acceptance path is the email-link flow `GET /app/invite/{invite_selector}/{invite_validator}` (`crates/web-server/handlers/team/accept_invite.rs`), which looks the invitation up by selector and only proceeds when `invitation.invitation_verifier_hash` matches the hash of the client-supplied validator, binding the join to the invitation's own team. `POST /o/accept_invite` is a second entry point that does none of that.

## Proof of concept

The attacker is any registered user; on sign-up they become TeamManager of their own team, which lets them create invitations. Team ids are sequential integers, so a victim team id enumerates trivially.

1. Create an invitation in your own team with role TeamManager (`POST /o/{your_team_id}/create_invite`) and note its `invite_id`.
2. Send the forged accept request:

```
POST /o/accept_invite
Cookie: <attacker session>
Content-Type: application/x-www-form-urlencoded

new_team_id=<victim_team_id>&team_id=<victim_team_id>&invite_id=<your_invite_id>
```

The server inserts `(attacker_user_id, victim_team_id, [TeamManager])` into `iam.team_users`, and the attacker is now a TeamManager of the victim team. The invitation is not consumed (the follow-up delete is keyed on the caller's email and `new_team_id`, not `invite_id`), so the same invitation can be replayed against further teams.

## Impact

Cross-tenant privilege escalation. On a multi-tenant deployment, one ordinary user gains full member access (up to TeamManager) to every other team. Their chats, datasets and uploaded RAG documents, API keys and integration credentials are all exposed. There are no row-level-security policies behind the handlers, so a `team_users` row is all that stands between tenants.
