---
title: SSRF via outbound requests not covered by restrictedHTTPClient
summary: Any signed-in user can add a repository at an internal address and Artifact Hub will fetch from it even with restrictedHTTPClient on, so the server sends requests into its own network.
ghsa: GHSA-78c6-r2j5-6856
repo: artifacthub/hub
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N
score: 7.7
cwes: [CWE-918]
ecosystem: self-hosted
packages:
  - { name: artifacthub/hub, affected: '< 1.24.0', patched: 1.24.0 }
fixes:
  - https://github.com/artifacthub/hub/pull/4950
credits:
  - { login: NotAFlightRisk, role: finder }
  - { login: tonghuaroot, role: finder }
  - { login: tegioz, role: remediation_developer }
  - { login: cynthia-sg, role: remediation_reviewer }
timeline:
  - { date: 2026-10-08, event: reported }
  - { date: 2026-11-17, event: patched }
  - { date: 2026-11-17, event: released, note: 1.24.0 }
  - { date: 2026-11-17, event: published }
links:
  - { label: 1.24.0 release notes, url: 'https://github.com/artifacthub/hub/releases/tag/v1.24.0' }
---

## Summary

Any logged-in user can add a Helm repository, and the server fetches the repository's `index.yaml` from the user-supplied URL during the add, with no restriction on the host. The URL can point at a loopback, private-network or cloud-metadata address, so an ordinary user turns the server into a request proxy for internal targets. The `restrictedHTTPClient` mitigation does not apply here: the Helm index loader builds its own `getter.NewHTTPGetter`, not `util.SetupHTTPClient`, so even an instance with `restrictedHTTPClient` enabled (artifacthub.io itself) is affected.

## Details

Requests made by the OCI registry clients, the Helm index loader, the Helm chart values schema loader, the git client, Trivy and opm could reach private and other special purpose addresses even with the setting enabled. Requests that were restricted could still reach some special purpose ranges, such as 100.64.0.0/10, and were not checked when a proxy was configured using environment variables.

## Proof of concept

A user repository needs no organization and no authorization: `POST /api/v1/repositories/user/` with `{"kind": 0, "name": "x", "url": "http://<internal-host:port>/"}`. `Manager.Add` calls `validateURL` before anything else (`internal/repo/manager.go:195`); for a Helm repo that calls `LoadIndex`, which fetches `<url>/index.yaml`.

Run against the published `v1.23.0` source, calling the real `HelmIndexLoader.LoadIndex` with a repository URL pointing at a loopback listener (the address `restrictedHTTPClient` is meant to block):

```go
r := &hub.Repository{Name: "poc", Kind: hub.Helm, URL: ts.URL} // ts.URL is http://127.0.0.1:<port>
idx, _, err := (&HelmIndexLoader{}).LoadIndex(r)
```

The listener receives `GET /index.yaml` and the call returns the parsed index with no error, so the fetch to the internal address succeeds.

## Impact

GET SSRF to any host the server can reach (internal services, link-local cloud metadata), available to any authenticated user, and not stopped by `restrictedHTTPClient`. The sink is `downloadIndexFile`/`LoadIndex` in `internal/repo/helm.go`; routing this fetch through the restricted client closes it. Repository Update and the git clone path (ClaimOwnership) reach similar unrestricted fetches.

Error responses from those addresses could be exposed through repository tracking and scanning errors, which are publicly readable. Content served by OCI registries and git servers on those addresses could also be indexed and published as packages.

Deployments with `restrictedHTTPClient` enabled are affected, as they rely on it to block these requests. The setting is disabled by default, so deployments that have not enabled it have no such restriction, with or without this fix.

## Patches

Fixed in version 1.24.0. With `restrictedHTTPClient` enabled:

- Restrictions now apply to registry, Helm index and git requests, including redirects.
- More special purpose address ranges are blocked.
- Proxies configured using environment variables are ignored, as restrictions could not be enforced on the final destination. Requests made to log in using GitHub, Google or OIDC are not restricted and still use them.
- Details from registries and Trivy are no longer included in scanning errors.

In all deployments:

- The scanner now pulls images itself, and Trivy scans a local copy, so Trivy no longer connects to the images' registries.
- Chart values schemas are no longer validated when extracting container images, so references in them are no longer fetched.
- Support for `oci://` OLM repositories has been removed, and opm is no longer used. Existing ones are no longer tracked and report a tracking error.

Deployments with this setting enabled can no longer reach OCI registries, Helm repositories or git servers on private or other special purpose addresses, including hostnames that resolve to them. Those that reach external services only through a proxy configured using environment variables will lose access to them.

## Workarounds

Block outbound connections from the hub, tracker and scanner pods to private and link-local address ranges, for example with a Kubernetes NetworkPolicy. Allow only the destinations they need, such as the database, DNS, the Trivy service (scanner) and, if used, an SMTP server or internal OIDC issuer (hub). This does not cover connections inside a pod, such as localhost.
