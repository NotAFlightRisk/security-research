---
title: SSRF in BlockDiag engines via node image URLs
summary: A BlockDiag diagram can name any URL or local file as a node's image and Kroki fetches it, so anyone can reach internal services and read images back, even in secure mode.
ghsa: GHSA-jwh8-j584-79hp
repo: yuzutech/kroki
severity: medium
cwes: [CWE-918]
ecosystem: maven
packages:
  - { name: 'io.kroki:kroki-server', affected: '<= 0.35.0', patched: 0.36.0 }
fixes:
  - https://github.com/yuzutech/kroki/commit/becd3b4a86754cb08d0fe54f65e92a6cab542409
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: FanzyBear, role: finder }
  - { login: ggrossetie, role: remediation_developer }
timeline:
  - { date: 2026-10-14, event: reported }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-11-09, event: released, note: 0.36.0 }
  - { date: 2026-11-09, event: published }
links:
  - { label: 0.36.0 release notes, url: 'https://github.com/yuzutech/kroki/releases/tag/v0.36.0' }
---

## Summary

The BlockDiag family of engines (blockdiag, seqdiag, actdiag, nwdiag, packetdiag, rackdiag) fetches a node's `icon` and `background` image over HTTP when the diagram names one as a URL. Kroki passes the diagram source to the `blockdiag` binary unchanged and `KROKI_SAFE_MODE=secure`, the default, never reaches it, so an unauthenticated request to `POST /blockdiag/svg` makes the server fetch any URL the diagram names. The response embeds the fetched bytes when the target returns an image, so an internal endpoint's body is read back; other targets are a blind request.

## Proof of concept

Reproduced against `kroki-standalone-server-v0.33.0.jar` (the current release) run with its defaults (`KROKI_SAFE_MODE=secure`) and the bundled `blockdiag` 3.4.2 binary the Docker image installs, with a listener on `127.0.0.1:8777`:

```
curl -s -X POST http://127.0.0.1:8099/blockdiag/svg --data-binary 'blockdiag {
  A [icon = "http://127.0.0.1:8777/icon"];
  B [background = "http://127.0.0.1:8777/bg"];
  A -> B;
}'
```

The listener receives `GET /icon` and `GET /bg` from the server, and the returned SVG carries both fetched images base64-encoded. No credentials are sent and the endpoint answers `200`.

The source never gates this. `Blockdiag.convert` runs the binary on the raw source with no safe-mode flag (`server/src/main/java/io/kroki/server/service/Blockdiag.java`); safe mode only restricts PlantUML, Vega, TikZ and Structurizr. In blockdiag, `set_icon`/`set_background` accept any `urlutil.isurl()` value (`src/blockdiag/elements.py:204`) and `get_image_size` opens it through `urlopen` (`src/blockdiag/utils/images.py:111`), at layout for every output format (`src/blockdiag/noderenderer/base.py:34`). The six sibling engines share the one binary and path.

## Impact

An unauthenticated client reaches internal services and cloud metadata (for example `http://169.254.169.254/`) from the server, and reads an image-returning target's body back out of the rendered diagram. This is the behaviour `KROKI_SAFE_MODE=secure` exists to prevent, applied to the other engines but not this one. It is distinct from the Mermaid companion SSRF (GHSA-px99-rjv4-49g8), whose fix is in the headless-browser network policy and does not touch the native BlockDiag engine.

## Local file read

The same `icon` and `background` attributes also accept a local path, which blockdiag reads with `open()` and embeds in the output. An unauthenticated client can therefore also read local image files readable by the Kroki process. This was reported independently by @FanzyBear in GHSA-cpqq-p388-933r (reproduced on `yuzutech/kroki:0.35.0`), which was closed as a duplicate of this advisory.

## Patches

Fixed in Kroki 0.36.0. Kroki now ships blockdiag 3.4.3, which adds a `--no-external-images` flag, and passes it unless Kroki runs with `KROKI_SAFE_MODE=unsafe`: the `icon` and `background` images that name a URL or a local path are ignored.

## Workarounds

Upgrade to 0.36.0. Otherwise, block the BlockDiag routes (`/blockdiag`, `/seqdiag`, `/actdiag`, `/nwdiag`, `/packetdiag`, `/rackdiag`) in a reverse proxy, or restrict the outbound network access of the Kroki container.
