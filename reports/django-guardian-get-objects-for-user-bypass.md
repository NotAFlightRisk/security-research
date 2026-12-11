---
title: get_objects_for_user returns objects the user lacks a required permission on
summary: When a user has one of the requested permissions globally, get_objects_for_user stops checking they have all the rest, so views built on it expose objects they can't fully act on.
ghsa: GHSA-5729-mvhf-9gq4
repo: django-guardian/django-guardian
severity: medium
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N
score: 5.4
cwes: [CWE-863]
ecosystem: pypi
packages:
  - { name: django-guardian, affected: '>= 1.3, < 3.5.1', patched: 3.5.1 }
fixes:
  - https://github.com/django-guardian/django-guardian/commit/8adb911713f1017b2473e697adbfecbaaaa60127
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: thclark, role: coordinator }
  - { login: Natgho, role: remediation_developer }
timeline:
  - { date: 2026-09-27, event: reported }
  - { date: 2026-10-04, event: triaged }
  - { date: 2026-10-12, event: patched }
  - { date: 2026-10-12, event: published }
  - { date: 2026-10-16, event: released, note: 3.5.1 }
links:
  - { label: 3.5.1 release notes, url: 'https://github.com/django-guardian/django-guardian/releases/tag/3.5.1' }
---

## Summary

`guardian.shortcuts.get_objects_for_user(user, perms)` with `any_perm=False` is documented to return only the objects for which the user holds every requested permission, counting the user's global permissions, their own per-object permissions, and their groups' per-object permissions. When the user holds a global (model-level) permission for at least one requested permission and two or more permissions still remain after those are set aside, the group branch stops enforcing "all remaining permissions". It unions in every object for which one of the user's groups holds any single remaining permission, so an object the user cannot fully act on is returned as though they can. This happens under the default arguments (`use_groups=True`, `any_perm=False`, `accept_global_perms=True`), which also back `PermissionListMixin` and the admin filtering helpers.

## Proof of concept

Installed from PyPI: `pip install django-guardian==3.5.0`.

```python
user = User.objects.create(username="alice")
team = Group.objects.create(name="team")
user.groups.add(team)
target = Group.objects.create(name="target")     # the object under test

assign_perm("auth.view_group", user)             # global, model-level
assign_perm("auth.change_group", team, target)   # group object perm: only one of the two remaining

objs = get_objects_for_user(
    user, ["auth.view_group", "auth.change_group", "auth.delete_group"]
)                                                 # all defaults

print(user.has_perm("auth.delete_group", target))  # False - the user cannot delete it
print(list(objs.values_list("name", flat=True)))   # ['target'] - returned anyway
```

`target` needs view (global), change (group) and delete. Nothing grants delete, and `has_perm` confirms the user lacks it, yet `get_objects_for_user` returns `target`. Removing the global `view_group` makes the correct branch run and the result is empty, which isolates the cause to the global-permission path. Verified on 3.5.0; the same branch is present throughout the 3.x and 2.x lines.

## Impact

Applications call `get_objects_for_user` (directly, or through `PermissionListMixin` and the admin mixins) to decide which objects a user may act on. In this configuration the returned queryset includes objects the user is missing a required permission on, so a list view, a bulk action, or an admin screen built on it exposes or operates on objects outside the user's permissions. Triggering it needs a check for two or more object permissions, a user with a global permission for at least one of them, and group object permissions supplying only part of the rest - all reachable under default settings and an ordinary permission layout, such as a broad global `view` alongside object-scoped `change` and `delete`.
