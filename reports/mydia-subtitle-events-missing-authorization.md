---
title: Missing authorization on subtitle LiveView events
summary: Any signed-in user, even a view-only guest, can delete any subtitle track in the library and shift subtitle timing for everyone who watches.
ghsa: GHSA-v7xr-mv9w-6q2h
repo: getmydia/mydia
severity: medium
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: getmydia/mydia, affected: '<= 0.19.0', patched: 0.19.1 }
fixes:
  - https://github.com/getmydia/mydia/commit/0dc6d3759f0dc59d73d05656803e6b634bc99a86
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: arsfeld, role: remediation_developer }
timeline:
  - { date: 2026-11-23, event: reported }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: released, note: 0.19.1 }
  - { date: 2026-11-24, event: published }
links:
  - { label: 0.19.1 release notes, url: 'https://github.com/getmydia/mydia/releases/tag/v0.19.1' }
---

## Summary

The subtitle editing events in `MediaLive.Show` act on a client-supplied id with no authorization check, while every other media-mutating event on the same LiveView checks one. Any signed-in user, including the view-only `readonly` and `guest` roles, can delete any subtitle track in the library (its file and database row), shift any track's playback offset for every viewer, and spend the server's subtitle-provider quota.

## Details

`/media/:id`, `/movies/:id` and `/tv/:id` all mount `MediaLive.Show` inside the `:authenticated` live_session, whose only `on_mount` is `{UserAuth, :ensure_authenticated}` (`lib/mydia_web/router.ex`), so every authenticated role shares it. Roles are `admin`, `user`, `readonly` and `guest`, and `Authorization.can_update_media?/1` is true only for `admin` and `user` (`lib/mydia/accounts/authorization.ex`); new accounts default to `guest` (`lib/mydia/accounts/user.ex`).

The media-mutating events gate on this. `delete_media_file` calls `Authorization.authorize_delete_media/1`, `save_category` calls `authorize_update_media/1`, and `pre_transcode` resolves the file through the scope-aware `Mydia.Media.authorize_media_file_id/2` (`lib/mydia_web/live/media_live/show/file_events.ex`, `category_events.ex`).

The handlers in `lib/mydia_web/live/media_live/show/subtitle_events.ex` call neither. `delete_subtitle/2` passes the client's `subtitle-id` straight to `Mydia.Subtitles.delete_subtitle/1`, which does `Repo.get(Subtitle, subtitle_id)` and then deletes the file from storage and the row, with no role, scope or ownership check (`lib/mydia/subtitles.ex`). `set_subtitle_offset/2` and `nudge_subtitle_offset/2` write `subtitle_track_settings`, which is keyed on `(media_file_id, track_ref)` with no user column, so the change is global. `save_subtitle_upload`, `resync_subtitle`, `rescan_subtitles` and `fetch_season_subtitles` likewise act on a client id with no check.

## Proof of concept

Sign in as a `readonly` or `guest` user and open any media item you can view; the rendered subtitle track list (and the `open_subtitle_manage` event, also ungated) carries each track's id. Over the LiveView socket, push `delete_subtitle` with that id:

```
# phx event over the established LiveView channel for /media/<item-id>
event: "delete_subtitle"
payload: {"subtitle-id": "<a track id from the page>"}
```

The server runs `SubtitleEvents.delete_subtitle/2` then `Mydia.Subtitles.delete_subtitle/1`, deletes the subtitle file and its row, and replies with "Subtitle deleted successfully". The same user can push `set_subtitle_offset` with any `media-file-id`/`track-ref` to move a track's offset for all viewers.

## Impact

A view-only account (the `readonly` and `guest` roles exist precisely so an operator can share a library without granting write access) can destroy subtitle tracks across the whole library and tamper with playback for everyone. A rating- or category-restricted `user` can reach the same events for items outside their restrictions, since the handlers never apply the scope check their siblings use. The id is the only thing needed, and it is handed to the user for any item they can see.
