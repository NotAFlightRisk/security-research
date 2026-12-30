---
title: Publisher can edit and delete other users' notes, including the admin's (missing ownership check)
summary: Anyone with the publisher role on a Publify blog can rewrite or delete other people's notes, the admin's included. A rewritten note still goes out under its original author's name.
ghsa: GHSA-5274-jf9v-66jg
repo: publify/publify
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N
score: 4.3
cwes: [CWE-639, CWE-862]
ecosystem: rubygems
packages:
  - { name: publify_core, affected: '<= 11.0.2', patched: 11.0.3 }
fixes:
  - https://github.com/publify/publify_core/pull/285
credits:
  - { login: kats1123, role: reporter }
  - { login: mvz, role: remediation_developer }
  - { login: NotAFlightRisk, role: reporter }
  - { login: brx-zyy, role: reporter }
  - { login: flying-adventure, role: reporter }
  - { login: mvz, role: coordinator }
timeline:
  - { date: 2026-11-29, event: reported, note: by us as GHSA-59fr-75x3-vj3w }
  - { date: 2026-12-18, event: patched }
  - { date: 2026-12-18, event: released, note: 11.0.3 }
  - { date: 2026-12-20, event: published }
links:
  - { label: publify_core change log, url: 'https://github.com/publify/publify_core/blob/v11.0.3/CHANGELOG.md' }
  - { label: The same gap when creating articles, url: 'https://github.com/publify/publify/security/advisories/GHSA-v3j7-88wx-xf6h' }
---

## Summary

A user with the publisher role can edit and delete notes that belong to other users, including the blog administrator's notes. Publify already treats notes as owner-only: `Note#access_by?` allows only the note's author or an admin, and the notes `show` action enforces it. The `edit`, `update` and `destroy` actions of `Admin::NotesController` skip that check.

This is the same class as GHSA-c273-c6vg-4pv5 (article update) and GHSA-v3j7-88wx-xf6h (article create): the ownership check exists, but some actions that reach the same records do not call it.

(The comment-deletion part of the original report was dropped, since it was already reported separately.)

## Details

Root cause (publify_core 11.0.1, current master):

- `app/controllers/admin/notes_controller.rb`: `before_action :find_note` loads `Note.find(params[:id])` for `edit`, `update`, `show` and `destroy`. Only `show` checks `@note.access_by?(current_user)`. `edit` renders the note, `update` calls `assign_attributes(note_params)` and `save`, and `destroy` calls `@note.destroy`, all with no ownership check.
- `app/models/ability.rb` gives publishers `manage` on `admin/notes`, so the request reaches these actions. Contributors cannot reach the controller, so the minimum role is publisher.

## Proof of concept

Verified live, on a disposable lab VM running Publify 11.0.1 with publify_core 11.0.1, Rails production mode, SQLite. Users: `admin` (id 1, admin profile) and `pub` (id 2, publisher profile). The admin owns note 1. All requests below were made with the publisher's session and a valid CSRF token.

Control:

- `GET /admin/notes/1` (show) -> 302 to `/admin/notes` (not allowed).

Attack:

- `GET /admin/notes/1/edit` -> 200, the edit form rendered with the admin's note body.
- `PATCH /admin/notes/1` with `note[body]=EDITED BY PUBLISHER kA` -> 302 to `/admin/notes`. A database read showed note 1 still owned by user 1 with body `EDITED BY PUBLISHER kA`, and the public page `/note/1-admin-note-original` served the new text.
- `DELETE /admin/notes/1` -> 302. A database read showed the admin's note deleted.

## Impact

A publisher can rewrite the published notes of any user, including the administrator, while the note keeps its original author, so the text appears on the public blog under someone else's name. The publisher can also delete those notes. Confidentiality is not affected (notes are public).

## Suggested fix

In `Admin::NotesController`, run the same `access_by?` check as `show` for `edit`, `update` and `destroy` (for example a `before_action` after `find_note` that redirects with `admin.base.not_allowed`).

Credit: kats1123 (Jona Kats). This report was prepared with AI assistance and verified by hand on a live instance (the control and attack requests above were run end to end, not inferred from source).

## Our report

`Admin::NotesController#update` and `#destroy` act on a note loaded by `id` with no ownership check, so any user holding the `publisher` role can overwrite or delete a note belonging to another user or to an admin.

The intended model is owner-or-admin: `Note#access_by?` is `user.admin? || user_id == user.id` (`app/models/note.rb:174-176`). Other places in the admin layer enforce it, and `#update` and `#destroy` do not:

- `#show` in the same controller redirects unless `@note.access_by?(current_user)` (`notes_controller.rb:14`).
- `Admin::ArticlesController` `edit`, `update` and `destroy` call `access_granted?`, which calls `article.access_by?` (`articles_controller.rb:29,65,107`).
- `Admin::FeedbackController` guards `update` and `destroy` on `access_by?` (`feedback_controller.rb:45,58`).
- `Admin::BaseController#destroy_a` checks `access_by?` before destroying (`base_controller.rb:17-19`).

The `publisher` role reaches these actions because `Ability#add_publisher_abilities` grants `can :manage, "admin/notes"` (`app/models/ability.rb:39`), and `login_required` only authorizes at controller granularity (`authorize!(params[:action], params[:controller])`), not per record.

## Our proof of concept

On a default multi-author blog, as a user with the `publisher` role (not an admin):

1. Open `/admin/notes`. The index lists every note, including other users' and admins', with their ids.
2. Overwrite another author's note: `PATCH /admin/notes/<id>` with `note[body]=<attacker text>`. `update` runs `@note.assign_attributes(note_params); @note.save` with no ownership check (`app/controllers/admin/notes_controller.rb:43-47`), where `find_note` loaded the note by raw id (`:70-72`). The note's public body (and `permalink`/`published_at`) is replaced.
3. Delete any note: `DELETE /admin/notes/<id>`. `destroy` runs `@note.destroy` (`:49-53`), again with no ownership check.

Notes are public: they render at `/notes` and `/note/:permalink`.

## Patches

Fixed in publify_core 11.0.3. The check has moved to where the note gets loaded, so it covers viewing, editing and deleting alike. A note with no user linked to it can only be edited by an admin, and the pull request says that goes for older ones.
