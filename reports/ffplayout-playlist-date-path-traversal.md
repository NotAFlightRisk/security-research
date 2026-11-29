---
title: Playlist save writes arbitrary .json via unvalidated date
summary: Anyone who can edit one channel's playlists in ffplayout can write or overwrite .json files anywhere the service can reach, including other channels' playlists.
ghsa: GHSA-8pq8-47w2-7767
repo: ffplayout/ffplayout
severity: medium
cwes: [CWE-22]
ecosystem: self-hosted
packages:
  - { name: ffplayout/ffplayout, affected: '<= 2.8.1', patched: 2.9.0 }
fixes:
  - https://github.com/ffplayout/ffplayout/commit/80afa8ac75ba61d87c9730114acea39dbb03608c
  - https://github.com/ffplayout/ffplayout/commit/526409a5a97df4d1dcf0c417f99e8678be419c00
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: jb-alvarado, role: remediation_developer }
timeline:
  - { date: 2026-11-15, event: reported }
  - { date: 2026-11-16, event: patched }
  - { date: 2026-11-17, event: released, note: 2.9.0 }
  - { date: 2026-11-17, event: published }
links:
  - { label: 2.9.0 release notes, url: 'https://github.com/ffplayout/ffplayout/releases/tag/v2.9.0' }
---

## Summary

Saving a playlist lets a low-privileged user write or overwrite any `.json` file the ffplayout process can reach, inside or outside the channel's storage. `POST /api/playlist/{id}` takes the playlist `date` from the request body and builds the file path from it with no validation, so a `date` that is an absolute path or contains `../` escapes the channel's playlist directory. The sibling read path validates the same field; the write path does not.

## Details

`save_playlist` (`crates/app/src/api/routes/playlist.rs`) allows the `User` role on the channel (`ensure_any_authority([GlobalAdmin, ChannelAdmin, User])` then `ensure_channel_or_admin(id)`), and passes the body straight to `write_playlist` (`crates/app/src/utils/playlist.rs`).

`write_playlist` takes `json_data.date` (a plain `String`, no deserialize guard) and builds `playlists.join(d[0]).join(d[1]).join(date).with_extension("json")`, where `d = date.split('-')`. Rust's `Path::join` replaces the whole path when its argument is absolute, so `date = "/var/www/html/shell-x"` yields `/var/www/html/shell-x.json`; a relative `date` with `../` segments traverses the same way. Nothing calls `norm_abs_path` or any containment check here, unlike the rest of the codebase. The parent directory is created with `create_dir_all`, and the file is opened with truncate+create, so the target need not exist. The read path `read_playlist` (same file) parses `date` with `NaiveDate::parse_from_str` first, which is exactly the check the write path is missing.

## Proof of concept

As a `User`-role token for a channel id you belong to:

`POST /api/playlist/<id>` with body `{"channel":"x","date":"/tmp/ffp_poc-x","program":[{"source":"MARKER","in":0,"out":1,"duration":1}]}`

A file `/tmp/ffp_poc-x.json` is written containing your JSON. A relative `date` such as `2025-01-/../../../<other channel>/playlists` overwrites another channel's playlist instead.

## Impact

Any account that can edit one channel's playlists can create, overwrite or truncate arbitrary `.json` files as the ffplayout service account - overwriting other channels' playlists to change what they broadcast, or clobbering `.json` files elsewhere on the host. The write content is a fixed playlist skeleton with attacker-controlled string fields, so this is an integrity and tampering issue rather than direct code execution.
