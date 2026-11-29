---
title: 'Backup imports can re-assign and modify another portfolio''s transactions'
summary: A read-only member of a shared portfolio can restore a backup row carrying one of its transaction IDs, which moves that transaction into their own portfolio and overwrites it.
ghsa: GHSA-qw3f-cg63-5h6f
repo: investbrainapp/investbrain
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L
score: 5.4
cwes: [CWE-639]
ecosystem: self-hosted
packages:
  - { name: investbrainapp/investbrain, affected: '<= 1.3.0', patched: v1.3.1 }
fixes:
  - https://github.com/investbrainapp/investbrain/commit/63318371f3370a8ae72ebb7387b08a90b993c40a
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: hackeresq, role: coordinator }
  - { login: hackeresq, role: remediation_developer }
timeline:
  - { date: 2026-10-15, event: reported }
  - { date: 2026-10-15, event: patched }
  - { date: 2026-10-15, event: released, note: v1.3.1 }
  - { date: 2026-10-15, event: published }
links:
  - { label: v1.3.1 release notes, url: 'https://github.com/investbrainapp/investbrain/releases/tag/v1.3.1' }
---

## Summary

Investbrain lets several users share a portfolio, and any member can restore data from a backup spreadsheet. The transaction import matches each row to an existing record by the spreadsheet's `transaction_id` and writes it with `Transaction::upsert(..., ['id'], [...])`, but the only access check confirms the row's `portfolio_id` is one the importer can write to - a different key. So a member who knows another user's transaction ID can import a row carrying that ID plus their own `portfolio_id`, which moves the transaction into their portfolio and overwrites its fields, with no write access to the portfolio it currently belongs to.

## Preconditions

All of the following are required:

- The attacker has a valid account on the same Investbrain instance.
- The attacker knows the UUID of the target transaction. Transaction IDs can't be guessed or enumerated. They don't appear in web URLs, and backup exports only include the user's own portfolios. In practice, the attacker has to be a member of the victim's portfolio (read-only or higher), or have been one before their access was removed.
- The attacker owns, or has full access to, a different portfolio to move the transaction into.

**Users with no relationship to the victim's portfolio can't realistically exploit this.**

## Proof of concept

Reproduced against the published `investbrainapp/investbrain:latest` (v1.3.0), default config, two ordinary accounts.

Owner O has portfolio P_O containing transaction T, and shares P_O with attacker A as read-only (`full_access = false`). A also owns their own portfolio P_A.

A learns T's ID the normal way: `GET /api/transaction` returns it, because `scopeMyTransactions` includes every portfolio the user is a member of, read-only shares included. A then imports a backup with one Transactions row:

```
Transaction ID = <T, the owner's transaction>
Portfolio ID   = <P_A, the attacker's own portfolio>
Symbol = HACK, Transaction Type = BUY, Quantity = 1, Currency = USD, Date = 2024-01-01
```

`validatePortfolioAccess` only checks the `portfolio_id` column (P_A, which A owns), so it passes. The upsert then matches the row by `id = T` and applies the update list, which includes `portfolio_id`:

```
BEFORE portfolio_id of T = <P_O>
AFTER  portfolio_id of T = <P_A>
symbol of T now = HACK
does victim O still have T? NO
```

The daily-changes import isn't affected (its conflict key is `(portfolio_id, date)`, which the check covers) and the portfolios import fails closed on the primary key. Only the transaction import keys the write on a value the access check never validates.

## Impact

**Limited.** Only users who were already trusted with read-only access to a shared portfolio, or who had it before, can exploit this. Within that group, a read-only member can change or remove transactions in a portfolio they were only allowed to view. That goes beyond what a read-only share should allow. Moved transactions disappear from the owner's portfolio and its holdings.

There's no confidentiality impact beyond what the read-only share already grants: the attacker could already see these transactions. Nothing is exposed to unrelated users or across tenants.

## Patches

**Fixed in v1.3.1.** The transaction import now also requires full access to the portfolio each existing transaction currently belongs to, not just the portfolio named in the spreadsheet row.

Thank you @NotAFlightRisk for responsibly disclosing and the descriptive write-up!
