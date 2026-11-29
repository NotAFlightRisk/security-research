---
title: Cross-user podcast data disclosure via unchecked user_id
summary: Any signed-in PinePods user can read another user's podcast details, and check which feeds they're subscribed to, just by changing the user_id.
ghsa: GHSA-83j4-qpw6-7xpr
repo: madeofpendletonwool/PinePods
severity: medium
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: madeofpendletonwool/PinePods, affected: '<= 0.9.0', patched: 0.9.1 }
fixes:
  - https://github.com/madeofpendletonwool/PinePods/commit/890839e53a07976f5c494c100eb83f4312e76798
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: madeofpendletonwool, role: remediation_developer }
timeline:
  - { date: 2026-10-30, event: reported }
  - { date: 2026-11-03, event: patched }
  - { date: 2026-11-03, event: released, note: 0.9.1 }
  - { date: 2026-11-03, event: published }
links:
  - { label: 0.9.1 release notes, url: 'https://github.com/madeofpendletonwool/PinePods/releases/tag/0.9.1' }
---

## Summary

The `GET /api/data/get_podcast_details_dynamic` endpoint only checks that the API key is valid, then queries the database by a `user_id` taken straight from the query string. So any authenticated user can read another user's stored podcast row, and confirm whether a given user is subscribed to a given feed, by passing that user's id. The sibling endpoint `get_podcast_details` does the check this one is missing.

## Proof of concept

The vulnerable handler validates the key but never ties it to the caller:

```
// handlers/podcasts.rs  get_podcast_details_dynamic
require_valid_api_key(&state, &api_key).await?;              // validity only
let podcast_id = state.db_pool.get_podcast_id_by_feed(query.user_id, &query.podcast_url, ...).await?;
let details    = state.db_pool.get_podcast_details_raw(query.user_id, podcast_id).await?;
```

The safe sibling `get_podcast_details` right above it does the missing step:

```
let key_id = state.db_pool.get_user_id_from_api_key(&api_key).await?;
if key_id != query.user_id { return Err(AppError::forbidden("You can only view your own podcast details!")); }
```

`user_id` is a plain query parameter, and the SQL scopes by it directly (`... WHERE feedurl = $1 AND userid = $2`, `... WHERE podcastid = $1 AND userid = $2`), so the id is entirely attacker-chosen. PinePods user ids are small sequential integers (user 1 is the first admin), so a victim id is trivial to guess. Request:

```
curl "https://HOST/api/data/get_podcast_details_dynamic?user_id=1&podcast_url=https://feeds.example/show.xml&podcast_title=Show&podcast_index_id=0&added=true" \
     -H "Api-Key: $MY_OWN_KEY"
```

With `added=true` and a feed URL that user 1 is subscribed to, the response returns user 1's stored row (name, feed URL, description, author, artwork, category, website). A 404 means they are not subscribed to that feed, which is itself a usable oracle.

## Impact

On a shared multi-user instance this leaks what other users are subscribed to and the metadata they hold for it, which deanonymises listening interests across accounts. It is a read only, per feed (the attacker needs the feed URL), so it is not a bulk library dump, but the feed URLs of popular shows are public. The same pattern appears in several sibling read endpoints that validate `user_id` against the key but then look up by a global `podcast_id` with no user scope (`get_merged_podcasts`, `get_auto_transcribe`, `get_silence_trim`, `get_auto_ad_detect`, `get_ad_skip_auto_activate`), so a fix should cover those too.
