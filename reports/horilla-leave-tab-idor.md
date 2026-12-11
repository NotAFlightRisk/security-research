---
title: 'Leave-tab IDOR exposes any employee''s leave and medical data'
summary: Any logged-in employee can read anyone else's leave records, sick and maternity leave included, just by changing the id in a URL.
ghsa: GHSA-mr87-qrw6-rf3g
repo: horilla/horilla-hr
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
score: 6.5
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: horilla/horilla-hr, affected: '>= 2.0.0, <= 2.1.8', patched: 2.2.0 }
fixes:
  - https://github.com/horilla/horilla-hr/commit/dc81a101b557b8824911fbf20e2b4602d7218029
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: horilla-opensource, role: coordinator }
  - { login: horilla-opensource, role: remediation_developer }
timeline:
  - { date: 2026-10-18, event: reported }
  - { date: 2026-10-21, event: triaged }
  - { date: 2026-10-21, event: patched }
  - { date: 2026-10-21, event: released, note: 2.2.0 }
  - { date: 2026-10-21, event: published }
links:
  - { label: 2.2.0 release notes, url: 'https://github.com/horilla/horilla-hr/releases/tag/2.2.0' }
---

## Summary

Any authenticated employee can read any other employee's leave records, including leave-type names that reveal medical, sick or maternity leave, by changing the employee id in the leave profile-tab URL. The `employee_view_individual_leave_tab` view (`leave/views.py`, route `GET /leave/leave-tab/<int:pk>/`) is gated only by `@login_required` and performs no ownership, permission or reporting-manager check before returning the target employee's leave requests and leave-balance allocations. This is the same weakness as GHSA-mpw3-7c6v-vfjp (which scoped `user_request_one`); that fix did not cover this sibling view.

## Proof of concept

On the published `horilla/horilla-hr:2.1.8` image with two ordinary employees in one company, Alice (no roles, no permissions, not a reporting manager) and Bob:

1. Log in as Alice and request `GET /leave/leave-tab/<Bob's employee id>/`.
2. The response renders Bob's "Sick Leave" allocation and his leave request, though Alice's own tab (`/leave/leave-tab/<Alice id>/`) shows no such data.

Alice holds `is_superuser=False`, an empty permission set and manages nobody, so only `@login_required` is in force. The target id is a small sequential integer, so every employee's leave data is enumerable.

## Impact

A single low-privileged account discloses the whole company's leave records. Leave-type names are special-category data: they reveal who is on sick, medical or maternity leave. The sibling profile tabs (`about_tab`, `allowances_deductions_tab`, `shift_tab`) already carry `@owner_can_enter("employee.view_employee", Employee)`; applying the same decorator here closes the gap.
