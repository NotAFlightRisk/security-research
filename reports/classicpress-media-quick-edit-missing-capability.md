---
title: Missing capability enforcement in the media quick-edit attachment handler
summary: Anyone who can edit one of their own attachments, an Author by default, can use quick edit to create media categories and hand the attachment to any other user.
ghsa: GHSA-rx2m-q7x5-cprp
repo: ClassicPress/ClassicPress
severity: medium
cwes: [CWE-862]
ecosystem: packagist
packages:
  - { name: classicpress/classicpress, affected: '>= 2.2.0', patched: 2.8.0 }
fixes:
  - https://github.com/ClassicPress/ClassicPress/commit/a27909c37dbc8d2b114bb58438b19c5dbe94778b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: KTS915, role: remediation_developer }
  - { login: mattyrob, role: remediation_reviewer }
  - { login: xxsimoxx, role: remediation_reviewer }
  - { login: NotAFlightRisk, role: remediation_reviewer }
  - { login: mattyrob, role: coordinator }
timeline:
  - { date: 2026-11-11, event: reported }
  - { date: 2026-11-12, event: triaged }
  - { date: 2026-12-09, event: patched }
  - { date: 2026-12-09, event: released, note: 2.8.0 }
  - { date: 2026-12-09, event: published }
links:
  - { label: 2.8.0 release, url: 'https://github.com/ClassicPress/ClassicPress-release/releases/tag/2.8.0' }
---

## Summary

The AJAX handler `wp_ajax_quick_edit_attachment()` (`src/wp-admin/includes/ajax-actions.php`, added in CP-2.2.0) authorizes the request with a single `current_user_can( 'edit_post', $id )` check, then performs operations that normally require higher capabilities. A user who can edit one attachment of their own - an Author, by default - can create arbitrary `media_category` terms without `manage_categories`, and set the attachment's `post_author` to any user without `edit_others_posts`.

## Details

After the `edit_post` check at line 3377, line 3435 calls `wp_set_object_terms( $id, $_POST['media_category'], 'media_category' )` with the raw request value. When a submitted value is a term name that does not yet exist, `wp_set_object_terms()` creates it via `wp_insert_term()`, and neither function checks a capability - enforcement is expected in the caller. `media_category` is a hierarchical taxonomy whose `manage_terms` maps to `manage_categories` (`src/wp-includes/taxonomy.php:226`), a capability Authors do not hold, so this creates categories that the user could not otherwise create.

Separately, lines 3399-3421 read `$_POST['post_author']` and pass it to `wp_update_post()`. Setting an arbitrary author normally requires `edit_others_posts`; the handler never checks it, so an Author can reassign their attachment to any user id.

The sibling bulk handler `bulk_edit_attachments()` (`src/wp-admin/includes/media.php`) treats the same input safely: it runs `array_map( 'absint', ... )` over `media_category` (line 3881), so only existing term ids are accepted and no name can create a term.

## Proof of concept

1. Sign in as an Author and upload an image (Authors have `upload_files`).
2. Open the Media Library list view; the quick-edit form carries a valid `quickeditattachment` nonce.
3. POST to `admin-ajax.php` as that Author:

```
action=quick-edit-attachment
post_type=attachment
id=<id of the author's own attachment>
_inline_edit_attachment=<nonce from the media list>
media_category[]=injected-by-author
post_author=<user id of any other user>
```

4. A new `media_category` term `injected-by-author` now exists, and the attachment is owned by the other user - neither action is permitted to an Author through any other path.

## Impact

Any user with the Author role, or any role that can edit a single attachment, can create media-taxonomy terms and reassign attachment ownership that their capabilities are meant to prevent. On a multi-author site that crosses a privilege boundary the rest of ClassicPress, including the neighbouring bulk handler, enforces.
