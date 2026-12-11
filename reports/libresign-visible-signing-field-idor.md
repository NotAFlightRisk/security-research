---
title: Improper authorization in LibreSign visible signing-field updates
summary: Any LibreSign user who can manage documents can change or take over another signing request's visible signature fields, knocking required ones off it.
ghsa: GHSA-ww2q-jqvf-pjmp
repo: LibreSign/libresign
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N
score: 6.5
cwes: [CWE-639, CWE-862]
ecosystem: self-hosted
packages:
  - { name: LibreSign/libresign, affected: '>= 3.0.0, < 13.0.0' }
  - { name: LibreSign/libresign, affected: '>= 13.0.0, < 13.4.9', patched: 13.4.9 }
  - { name: LibreSign/libresign, affected: '>= 14.0.0, < 14.2.9', patched: 14.2.9 }
  - { name: LibreSign/libresign, affected: '>= 15.0.0, < 15.0.12', patched: 15.0.12 }
fixes:
  - https://github.com/LibreSign/libresign/commit/62e7059879cf18499e2a63f8bc414f05a8ed1181
  - https://github.com/LibreSign/libresign/commit/bfac50f6f6ef9627daf5469e3500723ad6f7f649
  - https://github.com/LibreSign/libresign/pull/9344
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: vitormattos, role: remediation_developer }
timeline:
  - { date: 2026-11-02, event: reported }
  - { date: 2026-11-04, event: triaged }
  - { date: 2026-11-04, event: patched }
  - { date: 2026-11-04, event: released, note: '13.4.9, 14.2.9 and 15.0.12' }
  - { date: 2026-11-04, event: published }
links:
  - { label: 13.4.9 release notes, url: 'https://github.com/LibreSign/libresign/releases/tag/v13.4.9' }
  - { label: 14.2.9 release notes, url: 'https://github.com/LibreSign/libresign/releases/tag/v14.2.9' }
  - { label: 15.0.12 release notes, url: 'https://github.com/LibreSign/libresign/releases/tag/v15.0.12' }
---

## Summary

LibreSign contains an improper authorization issue in API operations that manage visible signature and initials fields. In affected versions, an authenticated user with access to document-management functionality could reference an existing field without the server consistently verifying the field's association with the selected document and signing request.

## Impact

Successful exploitation could change or reassign visible signing fields belonging to a different signing request. This can remove required visible fields from their original request and disrupt a document-signing workflow.

The demonstrated impact concerns the integrity of visible signing-field records and placement. Available evidence does not demonstrate unauthorized access to document contents, modification of completed cryptographic PDF signatures, or cryptographic signature forgery.

## Affected and fixed versions

| LibreSign line | Confirmed affected release | First fixed release | Nextcloud |
| --- | --- | --- | --- |
| 13.x | 13.4.8 | [13.4.9](https://github.com/LibreSign/libresign/releases/tag/v13.4.9) | 33 |
| 14.x | 14.2.8 | [14.2.9](https://github.com/LibreSign/libresign/releases/tag/v14.2.9) | 34 |
| 15.x | 15.0.11 | [15.0.12](https://github.com/LibreSign/libresign/releases/tag/v15.0.12) | 35 |

The issue was independently reproduced in isolated environments on the three maintained lines and the development branch. The precise first affected release of each line has not been established by independent reproduction of every historical version; the version ranges represent conservative coverage of the relevant code paths.

Older, unsupported LibreSign versions below 13.0.0 may also have an analogous missing document-association check based on source inspection; exploitation has not been independently verified on every older release. No security backport is planned for those unsupported lines. Operators using older Nextcloud and LibreSign releases should migrate to a currently supported Nextcloud line and install its corresponding fixed LibreSign version.

## Resolution

The fix enforces server-side authorization and association checks before modifying existing visible signing fields. It ensures that the field and selected signing request are associated with the document being edited, and that the requester is permitted to modify the field. The delete operation validates document association while preserving valid envelope-to-child-file deletion.

Regression tests cover cross-user and cross-document attempts and verify that rejected requests leave persisted fields unchanged. The fix and corresponding tests are included in all three tagged releases:

- [13.4.9 regression tests](https://github.com/LibreSign/libresign/blob/v13.4.9/tests/php/Api/Controller/VisibleElementAuthorizationApiTest.php)
- [14.2.9 regression tests](https://github.com/LibreSign/libresign/blob/v14.2.9/tests/php/Api/Controller/VisibleElementAuthorizationApiTest.php)
- [15.0.12 regression tests](https://github.com/LibreSign/libresign/blob/v15.0.12/tests/php/Api/Controller/VisibleElementAuthorizationApiTest.php)

The release build and verification workflows completed successfully, and the fixed releases are available from GitHub Releases and the Nextcloud App Store.

## Remediation

Upgrade LibreSign to 13.4.9 (Nextcloud 33), 14.2.9 (Nextcloud 34), or 15.0.12 (Nextcloud 35), or a later fixed release in the same supported line. For unsupported Nextcloud versions, upgrade Nextcloud and then install the matching fixed LibreSign version.

Until upgraded, restricting untrusted access to document-management features and monitoring unexpected visible-field changes can reduce exposure but is not a complete workaround.

## Severity

Medium (CVSS v3.1: 6.5; CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N). CWE-639 and CWE-862.

## Acknowledgements

We thank security researcher [NotAFlightRisk](https://github.com/NotAFlightRisk) for responsibly reporting this issue through GitHub's private vulnerability reporting process.
