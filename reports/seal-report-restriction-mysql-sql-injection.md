---
title: SQL injection in report restriction values on MySQL/MariaDB
summary: With a MySQL or MariaDB source, someone who can only run a Seal Report report can type a value that rewrites its query, and read anything the report's database login can.
ghsa: GHSA-m2jp-w6g7-xgh9
repo: ariacom/Seal-Report
severity: medium
cvss: CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N
score: 5.9
cwes: [CWE-89]
ecosystem: nuget
packages:
  - { name: SealReportLibrary.NETCore, affected: '<= 10.2.0', patched: 10.3.0 }
fixes:
  - https://github.com/ariacom/Seal-Report/commit/6806138fd0cab29ddbe79ad7cf36d5f1c39f8040
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: ariacom, role: remediation_developer }
  - { login: ariacom, role: coordinator }
timeline:
  - { date: 2026-11-07, event: reported }
  - { date: 2026-11-09, event: triaged }
  - { date: 2026-11-09, event: patched }
  - { date: 2026-12-17, event: released, note: 10.3.0 }
  - { date: 2026-12-17, event: published }
links:
  - { label: 10.3 release notes, url: 'https://github.com/ariacom/Seal-Report/releases/tag/v10.3' }
---

## Summary

Seal Report builds each report's WHERE clause by quoting restriction values with `Helper.QuoteSingle`, which doubles single quotes but leaves backslashes alone. On a MySQL or MariaDB data source, whose default mode treats `\` as an escape character, a restriction value ending in a backslash escapes its own closing quote, so what follows is parsed as SQL rather than data. A user with run rights but no design rights, filling in a prompted free-text restriction, can inject into the query the report executes. The library already ships a backslash-aware helper, `Helper.EscapeSQLStringLiteral`, but applies it only on the enum-filter path (`MetaEnum`), not to restriction values.

## Proof of concept

A Text restriction value goes through `ReportRestriction.GetSQLValue`, which for a non-unicode column calls `Helper.QuoteSingle`. The result is substituted into the WHERE clause by a raw string replace (`execWhereClause.Replace("[" + restriction.GUID + "]", restriction.SQLText)` in `ReportModel`), with no parameter binding, and run against the source database. On a MySQL/MariaDB connection, supply this prompted value for a `col equals` restriction:

`\' OR 1=1-- `

`QuoteSingle` turns it into `'\'' OR 1=1-- '`, which MySQL reads as the literal `'` followed by `OR 1=1`, with the trailing quote commented out:

`WHERE col = '\'' OR 1=1-- '`

so the restriction matches every row. A `UNION` or subquery in place of `1=1` reads other tables within the connection account's reach.

## Impact

A report executor with no design rights bypasses the restriction and reads any data the report's database account can reach, and more on a writable account. Scope: MySQL or MariaDB data sources with a prompted free-text restriction. Other engines are unaffected: the Oracle and SQL Server branches encode the value differently, and PostgreSQL and SQLite don't treat the backslash as an escape by default.

## Patches

Fixed in Seal Report 10.3 (commit 6806138f). The restriction values (text, enumerated values, dates) are now quoted by `Helper.QuoteSQLStringLiteral`, which also doubles the backslashes on MySQL and MariaDB. The same quoting is used for the values inserted by the data load tasks in a MySQL database.

## Workarounds

If the upgrade to 10.3 cannot be done immediately, set the SQL mode `NO_BACKSLASH_ESCAPES` on the MySQL or MariaDB connections used by the reports (for example in the connection script or the server configuration), or remove the prompted free-text restrictions of the reports on these data sources.
