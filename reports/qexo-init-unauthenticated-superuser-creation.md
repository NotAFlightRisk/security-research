---
title: Unauthenticated admin account creation via /init/ setup endpoint
summary: Anyone who can reach a Qexo instance can replay its setup step without logging in and create their own superuser, which gets them the blog and its repository credentials.
ghsa: GHSA-5m55-fhx5-4qph
repo: Qexo/Qexo
severity: high
cwes: [CWE-306]
ecosystem: self-hosted
packages:
  - { name: Qexo/Qexo, affected: '<= 4.3.0', patched: 4.3.1 }
fixes:
  - https://github.com/Qexo/Qexo/commit/18bea13812df787c240d1310998e1688fa0f8c9e
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: am-abudu, role: remediation_developer }
timeline:
  - { date: 2026-11-08, event: reported }
  - { date: 2026-11-09, event: triaged }
  - { date: 2026-11-17, event: patched }
  - { date: 2026-11-17, event: released, note: 4.3.1 }
  - { date: 2026-11-17, event: published }
links:
  - { label: 4.3.1 release notes, url: 'https://github.com/Qexo/Qexo/releases/tag/4.3.1' }
---

## Summary

The `/init/` setup page (`init_view` in `hexoweb/views.py`) has no authentication and no "setup already complete" check on its POST path, so an unauthenticated attacker can replay the setup user-creation step against an already-configured instance and get a brand-new Django superuser. The guard added for GHSA-qfv8 was placed on the JSON API `/api/init_step/` (`@init_not_completed`), but its HTML-form sibling `init_view` dispatches the same steps through the same `InitService` with no such guard.

## Proof of concept

`init_view` runs `handle_user_step` whenever the request is a POST carrying `step=2`, and that handler calls `self.User.objects.create_superuser(...)` with only a password-match / non-empty / username-unique check (`hexoweb/init.py:121-131`). The `int(step) >= 6: redirect` guard is the `elif` branch of `if request.method == "POST"`, so it never runs for a POST. Against a fully set-up instance (an existing admin, `INIT=6`), from a fresh unauthenticated session:

```
# 1. GET /login/ to obtain a CSRF token (the csrftoken cookie is site-wide; /init/ 302s on GET when INIT=6)
curl -c jar -b jar http://host/login/
# 2. POST the setup user step with a new username, using the token from step 1
curl -b jar -H "X-CSRFToken: <csrftoken>" \
  --data "step=2&username=pwned&password=Attack3r!99&repassword=Attack3r!99" \
  http://host/init/
```

A new superuser `pwned` is created and `INIT` is reset from 6 to 3. Verified against the published `abudulin/qexo:latest` (4.3.0) image: an unauthenticated request created a second `is_superuser=True` account on an instance that already had its admin.

## Impact

Any unauthenticated network client that can reach the instance gets full administrative control: the forged superuser signs in at `/login/` and owns the editor, settings and the configured blog repository credentials. The same POST also resets `INIT` to 3, which reopens the provider step and lets the attacker repoint the instance at a repository and token of their choice.
