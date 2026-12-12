---
title: Any user can take over another user's reservation
summary: Any logged-in user can make themselves the owner of someone else's booking and change or delete it, because the check ran after the owner had already been swapped.
ghsa: GHSA-9chf-f284-rpgh
repo: LibreBooking/librebooking
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:L
score: 7.6
cwes: [CWE-639, CWE-863]
ecosystem: self-hosted
packages:
  - { name: librebooking, affected: '< 8.0.0', patched: 8.0.0 }
fixes:
  - https://github.com/LibreBooking/librebooking/commit/1086b9892b5487bfe9c7fdb8f99f2450f1ce88e9
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: belcirelk, role: remediation_developer }
  - { login: JohnVillalovos, role: remediation_reviewer }
  - { login: kats1123, role: reporter }
  - { login: joostgrunwald, role: reporter }
  - { login: JohnVillalovos, role: coordinator }
timeline:
  - { date: 2026-10-17, event: reported }
  - { date: 2026-11-06, event: triaged }
  - { date: 2026-12-03, event: patched }
  - { date: 2026-12-03, event: released, note: 8.0.0 }
  - { date: 2026-12-03, event: published }
links:
  - { label: 8.0.0 release notes, url: 'https://github.com/LibreBooking/librebooking/releases/tag/v8.0.0' }
---

## Summary

An authenticated low-privilege user can overwrite any other user's reservation and make themselves the owner. The update flow copies the owner from the request's `userId` field onto the loaded reservation before the ownership check runs, so the one rule that should stop this, `CurrentUserIsReservationUserRule`, compares the attacker against the value the attacker just supplied and always passes. The victim's reference number is handed to any logged-in user by the schedule, so picking a target is trivial.

The web form and the API are both affected, and so are recurring series.

## Affected versions

All releases up to and including 7.2.0.

## Proof of concept

Stood up the official `librebooking/librebooking:7.1.0` image with MariaDB and registered two ordinary users (`victim`, `attacker`) through the normal self-registration form. The shared resource and schedule are the ones a fresh install ships with.

```
# victim books resource 1 (owner_id = victim)
POST /Web/ajax/reservation_save.php
     reservationAction=create&userId=<victim>&resourceId=1&beginDate=...&beginPeriod=9:00 AM&...
  -> reservation created, owner = victim

# attacker reads the victim's reference number straight off the schedule feed
POST /Web/schedule.php?dr=reservations   (sid=1, date range)
  -> {... "ReferenceNumber":"6ad3a0f3...","ResourceId":"1" ...}

# attacker overwrites it, naming their OWN id as the owner
POST /Web/ajax/reservation_update.php
     reservationAction=update&referenceNumber=6ad3a0f3...&userId=<attacker>&resourceId=1&...
  -> HTTP 200, update succeeds
```

Afterwards the reservation's `owner_id` has changed from the victim to the attacker, the owner row in `reservation_users` is the attacker, and the title, times, description and resource are whatever the attacker sent. The victim no longer owns their booking.

## Details

On the update path the owner is set from the request before validation: `ReservationUpdatePresenter::BuildReservation` calls `$existingSeries->Update($this->page->GetUserId(), ...)` (`ExistingReservationSeries::Update`), and `GetUserId()` is the raw `userId` form field. Only then does `ReservationHandler::Handle` run the rules, and the sole ownership rule, `CurrentUserIsReservationUserRule`, checks `session->UserId == reservationSeries->UserId()` against that just-overwritten owner. The delete path (`ExistingReservationSeries::Delete`) leaves `_userId` alone, so the same rule correctly blocks a non-owner there, which is what shows the update behaviour is a bug rather than intended. The REST `ReservationSaveController::Update` has the same shape when the web-service API is enabled.

## Impact

Any authenticated user can silently reassign, overwrite or wipe any other user's reservation: its owner, times, title, resource and participants. On a multi-user booking system that is full control over everyone else's bookings, which is the thing the per-reservation ownership rule exists to prevent.

As the new owner they can also download the reservation's attachments, when reservation attachments are enabled. The same flaw let a group administrator act on reservations owned by users outside their groups.

This issue was also reported independently as GHSA-mxjg-jj46-cqvc and GHSA-7fv6-p23g-5rh8, which were closed as duplicates of this advisory.

## Patches

Fixed in 8.0.0. Edit rights on update are now checked against the stored owner and resources of the reservation.

After upgrading, resource and schedule administrators can no longer change the owner of a reservation.

## Workarounds

None. Upgrade to 8.0.0 or later.
