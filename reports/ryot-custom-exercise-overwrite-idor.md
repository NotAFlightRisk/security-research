---
title: Missing ownership check in updateCustomExercise overwrites arbitrary exercises
summary: Any logged-in user can overwrite the shared exercise catalogue or someone else's custom exercise, which then vanishes from everyone else's library.
ghsa: GHSA-4g7r-95vv-3r46
repo: IgnisDa/ryot
severity: medium
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: IgnisDa/ryot, affected: '<= v10.5.7' }
fixes:
  - https://github.com/IgnisDa/ryot/pull/1877
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: IgnisDa, role: remediation_developer }
timeline:
  - { date: 2026-11-12, event: reported }
  - { date: 2026-11-13, event: patched }
  - { date: 2026-11-13, event: released, note: 10.5.8 }
  - { date: 2026-11-13, event: published }
---

## Summary

`updateCustomExercise` lets any authenticated user overwrite an exercise they do not own. The resolver (`crates/resolvers/custom/src/lib.rs:38`) calls `update_custom_exercise` (`crates/utils/dependent/fitness/src/lib.rs:821`), which loads the row by the client-supplied `update.id` with no ownership or source check and writes the submitted fields over it. The seeded exercise catalog uses the public exercise name as its id (`crates/services/fitness/src/exercise_management.rs:218`), so a normal user can overwrite the shared global exercises as well as any other user's custom exercise.

## Proof of concept

Register an ordinary account (self-registration is on by default), then send one mutation naming a catalog exercise by its public id:

```graphql
mutation {
  updateCustomExercise(input: {
    update: {
      id: "Bench Press", name: "Bench Press", lot: REPS_AND_WEIGHT,
      level: BEGINNER, source: CUSTOM, instructions: ["edited by another user"],
      muscles: [], assets: { s3Images: [], s3Videos: [], remoteImages: [], remoteVideos: [] }
    }
  })
}
```

`update_custom_exercise` finds the `Bench Press` row (source `Github`, `created_by_user_id = None`), takes the non-delete branch, forces `source = Custom` and `created_by_user_id = <caller>`, and updates the row in place (lines 862-868). The same call with another user's custom id, which is `{name}_{lot}_{their_user_id}` (`generate_exercise_id`, `crates/utils/dependent/fitness/src/lib.rs:292`), overwrites and reassigns their private exercise.

## Impact

The sibling custom-entity updates all call `ensure_user_can_update_custom_entity` (`crates/services/miscellaneous/metadata-operations/src/lib.rs:472`), which rejects a row that is not `Custom` or not owned by the caller; the exercise update is the one path that does not. Both consequences are reachable by any logged-in user. A global catalog entry, once rewritten to `source = Custom` owned by the attacker, no longer matches the exercise-list filter `source == Github OR created_by_user_id == <user>` (`crates/utils/dependent/entity-list/src/lib.rs:916`) for anyone else, so it disappears from every other user's library and corrupts workout history that references it; this path needs no knowledge of other users, since catalog ids are public exercise names. A user's private custom exercise can be overwritten and taken over by anyone who learns their user id, which is exposed through shared collections, reviews and collaborators.
