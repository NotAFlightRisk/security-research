---
title: 'Arbitrary File Read (Path Traversal) via /file/*filepath endpoint'
summary: Anyone who can reach the agent's web port can read files outside the recordings folder, including the config file that holds every stored secret.
ghsa: GHSA-74pr-v2qv-pc7g
repo: kerberos-io/agent
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
score: 7.5
cwes: [CWE-22]
ecosystem: go
packages:
  - { name: github.com/kerberos-io/agent/machinery, affected: '< 3.13.0', patched: 3.13.0 }
fixes:
  - https://github.com/kerberos-io/agent/pull/342
  - https://github.com/kerberos-io/agent/pull/361
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: huseyn06huseynov442-code, role: reporter }
  - { login: router0mail, role: finder }
  - { login: cedricve, role: remediation_developer }
timeline:
  - { date: 2026-10-03, event: reported }
  - { date: 2026-10-21, event: patched }
  - { date: 2026-10-21, event: released, note: 3.13.0 }
  - { date: 2026-11-21, event: triaged }
  - { date: 2026-11-21, event: published }
links:
  - { label: 3.13.0 release notes, url: 'https://github.com/kerberos-io/agent/releases/tag/v3.13.0' }
---

## Summary

The agent's HTTP server registers `GET /file/*filepath` directly on the engine without the JWT middleware that guards the rest of the API, and the `Files` handler builds the on-disk path by concatenating the request path straight onto the recordings directory (`filePath := configDirectory + "/data/recordings" + c.Param("filepath")` in `machinery/src/routers/http/server.go`) with no sanitisation before `os.ReadFile`. An unauthenticated client that can reach the web port can therefore use `../` to leave the recordings directory and read other files, including the agent's own `data/config/config.json`. Because that file holds every stored secret, a single unauthenticated request discloses them.

## Proof of concept

```sh
# Start the agent from its official image (default settings, no camera needed):
docker run -d -p 8099:80 kerberos/agent:latest

# /api and /config require a JWT, but /file/*filepath has no auth middleware.
# ..%2f is an encoded ../ so the client doesn't normalise it away; one level
# escapes data/recordings into data/ and reads the agent config:
curl 'http://127.0.0.1:8099/file/..%2fconfig%2fconfig.json'
```

The response is `data/config/config.json` verbatim, including `key`, `hub_key`, `hub_private_key`, camera `onvif_username`/`onvif_password`, `mqtt_username`/`mqtt_password`, the TURN credentials, `encryption.symmetric_key`, `encryption.private_key` and `signing.private_key`. The handler applies no containment, so the read is confined only by the agent process's own filesystem access, not by the recordings directory.

## Impact

Any unauthenticated user with network access to the agent reads its stored secrets, which are otherwise reachable only through the authenticated `/api/config` endpoint. With the Hub private key and cloud-storage keys an attacker impersonates the device to the Kerberos Hub and its storage; with the ONVIF and recording keys they reach the camera and decrypt its recordings. The one-line fix is to attach the same JWT middleware to `/file` and reject request paths that escape the recordings directory.
