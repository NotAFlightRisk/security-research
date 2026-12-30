---
title: 'flyimg: unauthenticated command injection via video time option'
summary: Anyone who can reach a flyimg server can run their own shell commands on it, by hiding them in the video time option of an image URL. There's no login or URL signing by default.
ghsa: GHSA-p24g-h9m4-5j3v
repo: flyimg/flyimg
severity: critical
cwes: [CWE-77, CWE-78]
ecosystem: packagist
packages:
  - { name: flyimg/flyimg, affected: '<= 1.12.10', patched: 1.12.11 }
fixes:
  - https://github.com/flyimg/flyimg/commit/f9ee323e3b458d51b88e46676f9ff3367cbb0c05
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: sadok-f, role: remediation_developer }
  - { login: sadok-f, role: coordinator }
timeline:
  - { date: 2026-10-05, event: reported }
  - { date: 2026-10-26, event: triaged }
  - { date: 2026-10-26, event: patched }
  - { date: 2026-10-28, event: released, note: 1.12.11 }
  - { date: 2026-12-18, event: published }
links:
  - { label: 1.12.11 release notes, url: 'https://github.com/flyimg/flyimg/releases/tag/1.12.11' }
  - { label: The earlier webp-method advisory, url: 'https://github.com/flyimg/flyimg/security/advisories/GHSA-rmgv-gcwh-2pqh' }
---

## Summary

flyimg renders a thumbnail from a video source by building an ffmpeg command line as a string and running it through `proc_open()`, which on Linux executes via `/bin/sh -c`. The `time` option, taken from the unauthenticated URL (the `tm_` segment), is folded into the generated output filename and appended to that command without `escapeshellarg()`, so shell metacharacters in it run arbitrary commands. By default there's no URL signing (`security_key: ''`) and no domain allowlist (`restricted_domains: false`), so the whole request is attacker-controlled. Same weakness as the fixed GHSA-rmgv-gcwh-2pqh (webp-method, patched in 1.12.3), in the video path the fix never touched.

In `VideoProcessor::generateVideoSourceImage()`, `$time` has only dots and colons stripped, then becomes part of `$videoSourceImagePath`, which is passed to the single-argument form of `Command::addArgument()`. That form appends its argument verbatim (only the optional second value is escaped), and `Processor::execute()` runs the result through `proc_open()`.

## Proof of concept

Reproduced against the official `flyimg/flyimg` Docker image (tested on 1.12.5, identical code in 1.12.6), default config, no auth. The source is a few-hundred-byte MP4 sent inline as a `data:` URI; `time` carries `1;sleep 8;`.

```
curl "http://TARGET/upload/tm_1%3Bsleep%208%3B/data:video/mp4;base64,<small-mp4>"
```

The server builds and runs:

```
/usr/bin/ffmpeg -y -i '/var/www/html/var/tmp/original-<md5>' -vf scale='iw:ih' -ss '1;sleep 8;' -f 'image2' -vframes '1' /var/www/html/var/tmp/original-<md5>-1;sleep 8; -hide_banner -loglevel 'error'
```

The quoted `-ss` copy is harmless; the unquoted filename copy makes the shell run `sleep 8`. A benign `time` returns in about 0.15s; `1;sleep 8;` takes about 8.1s. Any command runs as the web user.

## Impact

Unauthenticated remote code execution on the flyimg host, enough to read and exfiltrate secrets and cloud credentials, pivot and persist. The only preconditions are a video-typed source and ffmpeg, both present on the official Docker image, which accepts any `data:` or URL source by default.

## Remediation

Escape the generated path (or pass ffmpeg the arguments as an argv array), and validate `time` as a timestamp.

## Patches

Fixed in 1.12.11. The time has to look like a real ffmpeg timestamp now (`30`, `1:30` or `00:01:30.5`), and anything else is refused before a command gets built. The file paths that go into the other shell commands, for cropping, face detection and reading image info, are quoted as well.
