---
title: Publisher can delete or reclassify any article's comments
summary: On a Publify blog, anyone with the publisher role can delete or hide the comments on everyone else's articles, the admin's included, and empty the whole spam queue.
ghsa: GHSA-wg94-cjcf-jq37
repo: publify/publify
severity: medium
cwes: [CWE-862]
ecosystem: rubygems
packages:
  - { name: publify_core, affected: '<= 11.0.2', patched: 11.0.3 }
fixes:
  - https://github.com/publify/publify_core/pull/288
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: mvz, role: remediation_developer }
  - { login: mvz, role: coordinator }
timeline:
  - { date: 2026-10-29, event: reported }
  - { date: 2026-10-30, event: triaged }
  - { date: 2026-12-18, event: patched }
  - { date: 2026-12-18, event: released, note: 11.0.3 }
  - { date: 2026-12-20, event: published }
links:
  - { label: publify_core change log, url: 'https://github.com/publify/publify_core/blob/v11.0.3/CHANGELOG.md' }
---

## Summary

Two feedback-moderation actions skip the per-article ownership check that the other actions in the same controller enforce, so a logged-in publisher can delete or reclassify comments on articles owned by other users, including administrators.

## Details

In `Admin::FeedbackController`, `edit`, `update` and `destroy` each check that the article is yours, or that you're an admin, before touching a comment (`app/controllers/admin/feedback_controller.rb:22`, `45`, `61`). `change_state` (`:81`) and `bulkops` (`:96`) do not. `change_state` runs `Feedback.find(params[:id]).change_state!` with no ownership check. `bulkops` loads `Feedback.find(ids)` from the `feedback_check` param and, by the submitted button value, deletes them (`Feedback.delete(id)`), marks them ham or spam, or runs `Feedback.where(state: "spam").delete_all` across the whole blog (`:108-130`).

The only gate is CanCan's coarse `authorize!(action, "admin/feedback")` in `login_required`, and the publisher role has `can :manage, "admin/feedback"` (`app/models/ability.rb`). So any user with access to this controller, meaning any publisher or administrator, can change the state of any feedback and bulk-remove it. The feedback index already lists every comment on the blog, so the ids are in front of the attacker.

## Proof of concept

As a publisher, empty the spam queue for the whole blog:

```
POST /admin/feedback/bulkops

bulkop_top=Delete all spam
```

Or delete a comment on someone else's article, by its id:

```
POST /admin/feedback/bulkops

feedback_check[<id>]=1&bulkop_top=Delete Checked Items
```

## Impact

Any publisher, a role meant to manage its own content, can delete or hide every comment on the site, including comments on other publishers' and administrators' articles, and can empty the spam queue blog-wide. The sibling `edit`, `update` and `destroy` actions enforce the ownership check, so are not affected.

## Patches

Fixed in publify_core 11.0.3. Changing a comment's state and the bulk actions only work on articles you're allowed to edit now, and only an admin can clear out all the spam in one go.
