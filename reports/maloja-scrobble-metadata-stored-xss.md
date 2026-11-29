---
title: Stored XSS via unescaped scrobble metadata
summary: Anyone with a scrobble API key can save a track title that's really HTML, and it runs as script for whoever views the charts, including a logged-in admin.
ghsa: GHSA-9vw8-rf55-xvr8
repo: krateng/maloja
severity: medium
cwes: [CWE-79]
ecosystem: pypi
packages:
  - { name: malojaserver, affected: '<= 3.2.6', patched: 3.2.7 }
fixes:
  - https://github.com/krateng/maloja/commit/9571b507f74cc9020812c7904811a49070ccb38a
  - https://github.com/krateng/maloja/commit/627218833039fc36804d65a0f34c0a7f4fc4c12b
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: krateng, role: remediation_developer }
timeline:
  - { date: 2026-10-05, event: reported }
  - { date: 2026-10-09, event: patched }
  - { date: 2026-10-09, event: released, note: 3.2.7 }
  - { date: 2026-10-09, event: published }
---

## Summary

Maloja builds its Jinja2 environment with `autoescape=select_autoescape(['html', 'xml'])` (`maloja/jinjaenv/context.py`) but loads every template under a `*.jinja` name (`maloja/server.py`), so autoescaping never applies. Scrobble metadata (track title, artist, album) sent to the documented `POST /apis/mlj_1/newscrobble` API is stored verbatim and rendered into several pages without escaping, so a title containing HTML becomes live markup. A scrobble API key only authorises scrobbling, not admin actions, so this lets a write-only credential run script in the browser of anyone viewing the pages, including the signed-in administrator.

## Proof of concept

Reproduced against `malojaserver` 3.2.6 installed from PyPI.

```sh
# Start the published package. A scrobble key is auto-created on first run.
pip install malojaserver==3.2.6
MALOJA_DATA_DIRECTORY=./data MALOJA_SKIP_SETUP=true maloja run
# the key is written to ./data/apikeys.yml

# Store a track whose title is HTML, using that scrobble key (default processing left on).
curl -X POST http://localhost:42010/apis/mlj_1/newscrobble \
     --data-urlencode "key=<SCROBBLE_KEY>" \
     --data-urlencode "artist=PwnArtist" \
     --data-urlencode 'title=pwn"><img src=x onerror=alert(document.domain)>'

# View the default dashboard as any unauthenticated visitor.
curl http://localhost:42010/
```

The top-tracks tile returns the title as live markup rather than text:

```html
<span>pwn"><img src=x onerror=alert(document.domain)></span>
```

The same unescaped value reaches `data-entity_name="..."` on `/charts_tracks` (where the `"` closes the attribute), and the `<title>` element on the track page. Default server-side processing (`maloja/cleanup.py`) only collapses whitespace and rewrites `[` `]`; it does not touch `<`, `>` or `"`.

## Impact

Any holder of a scrobble API key can store HTML that runs when the pages are viewed. The sinks sit on the default dashboard `/` and the public chart pages, which the administrator browses with the `maloja_sessiontoken` cookie set, so the injected script runs in that session and can call the session-only admin API: server settings, API-key management, scrobble deletion, full database export. A scrobble-only credential thus takes over the whole instance. Scrobble metadata normally comes from third-party sources (file tags, streaming services, the scrobbler clients the key is handed to) rather than the administrator, so a malicious title is realistic. This is separate from the reflected error-page XSS fixed in 3.2.2 (GHSA-4h72-34j6-j8x7), which escaped only the error template.
