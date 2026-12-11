---
title: Path traversal in transcoding endpoint escapes the media root
summary: Anyone on the network can add a few ../ to a transcode request and stream back media files from outside the one folder dms was set up to share.
ghsa: GHSA-h5jq-gj49-prj7
repo: anacrolix/dms
severity: medium
cwes: [CWE-22]
ecosystem: go
packages:
  - { name: github.com/anacrolix/dms, affected: '= 1.8.0', patched: 1.9.0 }
fixes:
  - https://github.com/anacrolix/dms/pull/200
  - https://github.com/anacrolix/dms/pull/202
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: anacrolix, role: remediation_developer }
timeline:
  - { date: 2026-11-25, event: reported }
  - { date: 2026-11-29, event: patched }
  - { date: 2026-11-29, event: released, note: 1.9.0 }
  - { date: 2026-11-29, event: published }
links:
  - { label: 1.9.0 release notes, url: 'https://github.com/anacrolix/dms/releases/tag/v1.9.0' }
---

## Summary

dms serves one media directory (the `-path` argument), but the `/res` transcoding endpoint builds the ffmpeg input path without keeping it inside that directory. Any client that can reach the HTTP port can pass a `..` path together with `transcode=web` and have the server transcode and stream back a media file from anywhere the dms process can read, outside the shared folder. There's no auth in the way: `/res` has no access check and the server binds every interface by default.

## Proof of concept

dms serving `/srv/media`, with a private file at `/srv/private/clip.mp4` outside it:

`GET /res?path=../private/clip.mp4&transcode=web`

streams back the transcoded contents of `/srv/private/clip.mp4`. Add more `../` to reach any absolute path. The same `..` on the raw download path (`/res` without `transcode`) is correctly rejected, so this is specific to the transcode branch.

## Details

`/res` resolves `filePath := server.filePath(path)`, which is `filepath.Join(server.RootObjectPath, filepath.Clean(path))`. After `Init()`, `RootObjectPath` is `"./"` (dms.go:975) and the real root is kept in `rootPath`, so `filepath.Clean` leaves the `..` and `filePath` becomes `../private/clip.mp4`.

On the raw path that's harmless, because `MimeTypeByPath` and `http.ServeFileFS` read through `server.FS = os.DirFS(root)`, and `fs.ValidPath` rejects anything containing `..`.

The transcode branch skips that guard. `MimeTypeByPath` returns an error for the escaping path, but the handler only acts on that error inside `if k == "" || mimeType.IsImage()` (dms.go:890), so with `transcode=web` (a non-empty, non-image key) the error is dropped and control reaches `serveDLNATranscode` (dms.go:915).

`serveDLNATranscode` re-anchors the path to the real root: `transcodePath = filepath.Join(me.rootPath, path_)` (dms.go:482), so `filepath.Join("/srv/media", "../private/clip.mp4")` is `/srv/private/clip.mp4`, and `WebTranscode` runs `ffmpeg -i /srv/private/clip.mp4 ... -f mp4 pipe:` and streams the output. ffmpeg gets an OS path, not an `fs.FS` path, so the `os.DirFS` confinement never applies. `/icon` has the same root cause: it passes `server.filePath(path)` straight to `ffmpegthumbnailer -i` (dms.go:688).

## Impact

A peer on the network can read any media file the dms user can read, outside the one directory the server was set up to share - other accounts' media, recordings, anything ffmpeg can decode. It's limited to files ffmpeg will decode, so it isn't an arbitrary text-file read, but it defeats the server's basic promise of exposing a single folder. `/res` has no IP allow-list either (the `allowedIps` check only guards the SOAP control endpoint), and the HTTP server listens on every interface by default.
