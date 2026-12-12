---
title: PRIVATE-TOKEN and JOB-TOKEN headers are forwarded to the redirect target on cross-origin redirects
summary: When GitLab redirects a request to another host, python-gitlab sends your private token or CI job token along with it, so whoever runs that host gets the token.
ghsa: GHSA-mqgx-45x3-rvwp
repo: python-gitlab/python-gitlab
severity: medium
cvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N
score: 5.9
cwes: [CWE-200, CWE-522]
ecosystem: pypi
packages:
  - { name: python-gitlab, affected: '>= 0.3, < 9.0.1', patched: 9.0.1 }
fixes:
  - https://github.com/python-gitlab/python-gitlab/pull/3478
credits:
  - { login: Faze-up, role: reporter }
  - { login: NotAFlightRisk, role: reporter }
  - { login: tinhatinh, role: reporter }
  - { login: jurikern, role: reporter }
  - { login: JohnVillalovos, role: remediation_developer }
  - { login: bufferoverflow, role: remediation_reviewer }
  - { login: max-wittig, role: remediation_reviewer }
  - { login: JohnVillalovos, role: coordinator }
timeline:
  - { date: 2026-09-21, event: reported }
  - { date: 2026-12-03, event: triaged }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-03, event: released, note: 9.0.1 }
  - { date: 2026-12-03, event: published }
links:
  - { label: 9.0.1 release notes, url: 'https://github.com/python-gitlab/python-gitlab/releases/tag/v9.0.1' }
---

## Summary

python-gitlab authenticates by attaching the token as a custom request header: `PRIVATE-TOKEN` for a personal/project token, `JOB-TOKEN` for a CI job token (`gitlab/_backends/requests_backend.py`). The client follows HTTP redirects, and `_check_redirects` (`gitlab/client.py`) only blocks redirects on POST/PUT requests, letting GET and HEAD redirects through. When the configured server answers a GET with a 30x redirect to a different host, port or scheme, `requests` strips the standard `Authorization` header but has no way to know that `PRIVATE-TOKEN` and `JOB-TOKEN` are credentials, so it forwards them unchanged. The token is sent to whatever host the redirect points at, not just the server the caller configured and trusted.

OAuth tokens are not affected: they travel in `Authorization`, which `requests` drops on a cross-host redirect.

## Affected versions

`python-gitlab` from 0.3 up to, but not including, 9.0.1. You're affected if you authenticate with `private_token` or `job_token`, and a request is redirected away from the GitLab origin you configured.

## Proof of concept

Installed from PyPI (`pip install python-gitlab==8.5.0`). Server A on `127.0.0.1` answers every GET with `302 Location: http://127.0.0.2:8082/leaked`; server B on `127.0.0.2` (a different host) records the auth headers it receives.

```python
import gitlab
# server A: 302 -> http://127.0.0.2:8082/leaked   (a plain GET redirect)
# server B on 127.0.0.2 records PRIVATE-TOKEN / JOB-TOKEN / Authorization

gitlab.Gitlab("http://127.0.0.1:8081", private_token="PRIVATE-secret").http_get("/version")
gitlab.Gitlab("http://127.0.0.1:8081", job_token="JOB-secret").http_get("/version")
gitlab.Gitlab("http://127.0.0.1:8081", oauth_token="OAUTH-secret").http_get("/version")
```

What server B receives:

```
private_token  -> {'PRIVATE-TOKEN': 'PRIVATE-secret'}
job_token      -> {'JOB-TOKEN': 'JOB-secret'}
oauth_token    -> nothing
```

`http_get` is documented public API and the config is default (`ssl_verify=True`, `keep_base_url=False`).

## Impact

Any GET that the configured server redirects to another origin forwards the caller's token to the redirect target. GitLab with object storage redirects downloads (job artifacts, package files, uploads, LFS) to S3/GCS/MinIO on a separate host, so in normal operation the token reaches the storage provider. There's no attacker in that case: the provider already holds the data, and the token gets there over HTTPS.

In practice exploitation is difficult, because an attacker needs all of the following:

- A GitLab instance the victim already trusts answers a request with a redirect to a host the attacker controls or can observe.
- The attacker cannot choose which paths `python-gitlab` requests, so this needs a resource whose redirect target they can set, such as a release asset link to an external URL.
- The victim fetches that specific resource through `python-gitlab` with a private or job token.

A leaked private token can be used against the GitLab API with the scopes of that token. A leaked job token is limited to what the CI job is allowed to access, and expires when the job ends.

## Patches

Fixed in `python-gitlab` 9.0.1. Upgrade to that version or later.

The fix adds `gitlab.GitlabRequestsSession`, a `requests.Session` subclass that `python-gitlab` now uses by default. It removes the `PRIVATE-TOKEN` and `JOB-TOKEN` headers in the same cases where `requests` removes `Authorization`: a redirect to a different host, port or scheme. The only change of scheme that keeps them is an upgrade from HTTP to HTTPS on the default ports. Redirects that stay on the same origin keep the token.

Two things to know when upgrading:

- **Custom sessions are not protected automatically.** If you pass your own `requests.Session` as `session=`, it is used unchanged and still forwards the token. Build your session from `gitlab.GitlabRequestsSession` instead:

  ```python
  import gitlab

  session = gitlab.GitlabRequestsSession()
  gl = gitlab.Gitlab(url, private_token=token, session=session)
  ```

- **Behaviour change.** A request that relied on the token reaching a redirect target on another host, port or scheme is no longer authenticated there. An example is a GitLab instance that redirects to a new hostname. Use the new URL when creating the `Gitlab` object.

## Workarounds

If you cannot upgrade:

- Authenticate with `oauth_token`.
- Pass a session that removes the token headers on cross-origin redirects:

  ```python
  import gitlab
  import requests


  class StripTokenSession(requests.Session):
      def rebuild_auth(self, prepared_request, response):
          super().rebuild_auth(prepared_request, response)
          if self.should_strip_auth(response.request.url, prepared_request.url):
              prepared_request.headers.pop("PRIVATE-TOKEN", None)
              prepared_request.headers.pop("JOB-TOKEN", None)


  gl = gitlab.Gitlab(url, private_token=token, session=StripTokenSession())
  ```

- On a self-managed GitLab instance, configure object storage with `proxy_download: true`, so that downloads are served through GitLab and not by a redirect to the storage provider.

## Credits

This issue was reported independently by four people. Each report was filed as a separate private advisory:

- Faze-up: `GHSA-vr6h-43g9-qq53`, reported 2026-06-09
- NotAFlightRisk: `GHSA-3qhh-44p2-w4p5`, reported 2026-09-21
- jurikern: `GHSA-wwwx-8qw5-wfpc`, reported 2026-10-18
- tinhatinh: `GHSA-7rvv-8f72-p72p`, reported 2026-12-02

Those four advisories describe the same issue and will not be published. This advisory covers all of them.
