---
title: Staff-only custom fields exposed to the ticket submitter
summary: Custom fields marked staff-only show up on the public ticket page and in the API, so whoever raised the ticket can read what staff wrote there, old values included.
ghsa: GHSA-vqhm-6cm7-rvcv
repo: django-helpdesk/django-helpdesk
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
score: 4.3
cwes: [CWE-200]
ecosystem: pypi
packages:
  - { name: django-helpdesk, affected: '>= 0.1.15, <= 2.6.0', patched: 2.6.1 }
fixes:
  - https://github.com/django-helpdesk/django-helpdesk/commit/65fd7c2abe946ae0387c4db0b582951170a80018
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: Benbb96, role: remediation_developer }
timeline:
  - { date: 2026-10-05, event: reported }
  - { date: 2026-10-12, event: patched }
  - { date: 2026-10-12, event: released, note: 2.6.1 }
  - { date: 2026-10-12, event: published }
links:
  - { label: 2.6.1 release notes, url: 'https://github.com/django-helpdesk/django-helpdesk/releases/tag/v2.6.1' }
---

## Summary

A custom field marked `staff_only` has its label and value rendered on the public ticket view, so the non-staff ticket submitter (and, with `HELPDESK_VIEW_A_TICKET_PUBLIC`, anyone who knows a ticket id and submitter email) reads data that was meant only for staff.

The `staff_only` flag is documented as "If this is ticked, then the public submission form will NOT show this field", and the submission form honours it, but no display path does: `public_view_ticket.html` iterates `ticket.ticketcustomfieldvalue_set.all` with no `staff_only` filter, and the change log on public follow-ups renders every `TicketChange` the same way, leaking the field's old and new values too.

## Proof of concept

Reproduced on a clean `pip install django-helpdesk==2.5.1` (Django 6.1), default settings.

```python
# A field staff treat as internal-only.
cf = CustomField.objects.create(name="internal_risk", label="Internal Risk Score",
                                data_type="varchar", max_length=100, staff_only=True)

q = Queue.objects.create(slug="support", title="Support")
t = Ticket.objects.create(queue=q, title="Need help", submitter_email="victim@example.com")

# Staff record an internal value, and a public reply that changed it.
TicketCustomFieldValue.objects.create(ticket=t, field=cf, value="FRAUD-RISK-9000")
fu = FollowUp.objects.create(ticket=t, title="Staff update", public=True)
TicketChange.objects.create(followup=fu, field="Internal Risk Score",
                            old_value="low", new_value="FRAUD-RISK-9000")

# The submitter opens their own ticket via the emailed link (no staff login).
Client().get("/helpdesk/view/", {"ticket": t.id, "email": t.submitter_email, "key": t.secret_key})
```

The response renders `Internal Risk Score: FRAUD-RISK-9000` and the line `Changed Internal Risk Score from low to FRAUD-RISK-9000`. The same page is served with only `ticket` and `email` (no secret key) once `HELPDESK_VIEW_A_TICKET_PUBLIC` is enabled, which the project's own demo and standalone configs set.

## Impact

Internal-only data that staff record in a `staff_only` custom field (internal notes, risk or fraud flags, account tier, and similar) is disclosed to the ticket requester, who is not staff. Public follow-ups additionally disclose the field's previous and new values through the ticket change log. The submission form already filters `staff_only`, so the fix is to apply the same filter on the public view and its change log.

## Additional affected path

The same data also reached the submitter through the REST API: `/api/user_tickets/`, which backs the "My Tickets" page for any authenticated user whose email matches the ticket's submitter, serialized every custom field (`PublicTicketListingSerializer`), staff-only ones included.

## Patches

Fixed in 2.6.1. The public ticket view only shows custom fields that are not staff-only and leaves changes to staff-only fields out of the follow-up change log. `/api/user_tickets/` no longer includes staff-only custom fields. Staff-facing views and the staff ticket API are unchanged.

## Workarounds

Until you can upgrade, avoid storing sensitive data in staff-only custom fields. Setting `HELPDESK_API_ENABLED = False` closes the API path, but not the public ticket view.
