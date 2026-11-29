---
title: Path traversal in whiteboard file convert reads arbitrary files
summary: Anyone in a plugNmeet room can read files off the server, including the config with its API secrets, which lets them mint their own admin tokens.
ghsa: GHSA-9px7-66rq-fv45
repo: mynaparrot/plugNmeet-server
severity: high
cwes: [CWE-22, CWE-200]
ecosystem: go
packages:
  - { name: github.com/mynaparrot/plugnmeet-server, affected: '<= 2.5.4', patched: 2.5.5 }
fixes:
  - https://github.com/mynaparrot/plugNmeet-server/commit/2fd9fc46ebeeef87581685330fc03566c2b4a3f7
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: jibon57, role: remediation_developer }
timeline:
  - { date: 2026-11-02, event: reported }
  - { date: 2026-11-02, event: patched }
  - { date: 2026-11-02, event: released, note: 2.5.5 }
  - { date: 2026-11-07, event: published }
links:
  - { label: 2.5.5 release notes, url: 'https://github.com/mynaparrot/plugNmeet-server/releases/tag/v2.5.5' }
---

## Summary

`POST /api/whiteboard/convert` takes a `filePath` from the request body and joins it onto the upload directory with no containment check (`filepath.Join(UploadFileSettings.Path, filePath)` in pkg/models/file_convert.go:143), so a value like `../../../../etc/passwd` escapes the directory. The endpoint sits behind the ordinary participant token check only, with no moderator gate, so any caller holding a valid room token can read a file from outside the upload directory. The file is converted to a PDF and rendered to PNG pages, and those pages are then served by the unauthenticated `GET /download/uploadedFile/*` route, giving arbitrary file read.

## Proof of concept

With a normal participant token for an active room:

```
curl -X POST https://host/api/whiteboard/convert \
  -H "Authorization: <participant JWT>" \
  -d '{"filePath":"../../../../etc/passwd"}'
```

The response returns `filePath` as `<roomSid>/<fileId>`. Fetch the rendered page with no auth:

```
curl https://host/download/uploadedFile/<roomSid>/<fileId>/page_1.png
```

A file is accepted as long as its sniffed type is in the default `allowed_types` (text, pdf, docx, xlsx, pptx, images). Plain-text files, including configs and PEM keys, sniff as text and convert.

## Impact

Any room participant can read server files under the default config. Reading the application config exposes the LiveKit and plugNmeet API secrets, which let an attacker mint moderator or admin tokens, so this is a path from an ordinary participant to full room and server control.
