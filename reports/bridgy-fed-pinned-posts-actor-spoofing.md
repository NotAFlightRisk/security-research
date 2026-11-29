---
title: 'Any actor can edit another user''s pinned posts'
summary: Any fediverse account can add or remove posts in someone else's pinned posts on Bridgy Fed, and those can then show up pinned on their bridged Bluesky profile.
ghsa: GHSA-j5pm-6g43-8ccc
repo: snarfed/bridgy-fed
severity: medium
cwes: [CWE-862]
ecosystem: self-hosted
packages:
  - { name: snarfed/bridgy-fed, affected: router < 20261124t030909, patched: router == 20261124t030909 }
fixes:
  - https://github.com/snarfed/bridgy-fed/commit/cea2489322b6a690c348c93b4f4ea270cb3962c0
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: snarfed, role: remediation_developer }
timeline:
  - { date: 2026-11-22, event: reported }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: published }
---

## Summary

The ActivityPub inbox handler `handle_pin_change` (`activitypub.py`) applies an incoming `Add` or `Remove` activity to the pinned-posts (`featured`) collection of the user named in the activity's `actor` field, but it never checks that the HTTP Signature on the request was actually made by that actor. Any remote ActivityPub actor can therefore add or remove entries in any bridged user's stored pinned-posts collection by sending one signed `Add`/`Remove` activity that names the victim as its `actor`. The sibling inbox handler `handle_quote_request` does bind the signer to the actor; the pin handler does not.

## Proof of concept

The attacker is any fediverse actor with their own key. The victim is any Mastodon-style user Bridgy Fed has stored, whose `featured` collection id is public in their profile. The attacker POSTs this activity to the shared inbox, signing the request with their OWN key (not the victim's):

```
POST /ap/sharedInbox
# HTTP Signature made with the attacker's own actor key

{
  "@context": "https://www.w3.org/ns/activitystreams",
  "type": "Add",
  "id": "https://victim.example/users/alice/add-1",
  "actor": "https://victim.example/users/alice",
  "target": "https://victim.example/users/alice/collections/featured",
  "object": "https://attacker.example/users/mallory/statuses/1"
}
```

The signature verifies as the attacker (`authed_as` = attacker). The inbox's domain checks pass: the activity `id` is on the victim's domain so it matches `actor`'s domain, and `Add`/`Remove` are not CRUD verbs so the object-domain check is skipped. `handle_pin_change` then loads the victim via `ActivityPub.get_by_id(activity['actor'])`, confirms `target` is the victim's `featured` id, inserts the attacker's `object` into the victim's stored `featured` collection and persists it with `user.obj.put()`, without ever comparing `authed_as` to the actor.

## Impact

Any remote actor can tamper with any bridged user's pinned-posts collection as stored by Bridgy Fed: inject an arbitrary post as "pinned", or strip the user's real pins. The change persists in the datastore until that profile is next reloaded. The stored `featured` collection is read when the profile is bridged to ATProto (`atproto.py`), so a corrupted copy consumed before a reload can pin the attacker's chosen post, or remove the user's pins, on the victim's bridged Bluesky profile.

## Details

`Add`/`Remove` activities are dispatched to `handle_pin_change` before the normal `receive` path, which is where the `actor == authed_as` binding is enforced. The GHSA-37r7 inbox checks confirm that the actor, activity and object share a domain, but they do not bind the HTTP Signature signer to the `actor` field, and the object-domain check does not run for the non-CRUD `Add`/`Remove` verbs. `handle_pin_change` loads the target user from the attacker-supplied `actor` and writes with a bare `user.obj.put()`, which performs no owner authorization. Adding `if authed_as != actor_id: error(..., status=403)` at the top of the handler, mirroring `handle_quote_request`, closes it.
