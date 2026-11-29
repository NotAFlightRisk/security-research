---
title: Path traversal in attachment upload overwrites arbitrary files
summary: Any logged-in user can write over files outside their own folder, wiping the account database for everyone or another user's diary entries.
ghsa: GHSA-7xxq-wv8c-44r9
repo: PhiTux/DailyTxT
severity: high
cwes: [CWE-22]
ecosystem: self-hosted
packages:
  - { name: PhiTux/DailyTxT, affected: '<= 2.7.0', patched: 2.7.1 }
fixes:
  - https://github.com/PhiTux/DailyTxT/commit/ee7306d17af6307830ba971f614ef7ecd3af5b3e
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: PhiTux, role: remediation_developer }
timeline:
  - { date: 2026-11-23, event: reported }
  - { date: 2026-11-23, event: patched }
  - { date: 2026-11-23, event: released, note: 2.7.1 }
  - { date: 2026-11-23, event: published }
---

## Summary

The `uuid` field on `POST /api/logs/uploadFile` is placed straight into the storage path with no sanitisation, so any logged-in user can make the server write a file outside their own data directory - anywhere the process can reach. A `uuid` of `../../users.json` overwrites the account database, which logs every user out and blocks all further logins and registrations; `../../<otherUserID>/<year>/<month>.json` destroys another user's diary. The same unchecked path reaches `os.Open` on download and `os.Remove` on delete.

## Details

`WriteFile` (backend/utils/file_handling.go:326) builds the destination as `filepath.Join(Settings.DataPath, fmt.Sprintf("%d/files/%s", userID, uuid))` and calls `os.Create` on it. `uuid` arrives straight from `r.FormValue("uuid")` in `UploadFile` (backend/handlers/files.go:71) with no check anywhere between the request and the filesystem. `filepath.Join` resolves the `..` segments, so the result leaves the intended `<userID>/files/` directory. `ReadFile` (:353) and `RemoveFile` (:378) use the same `fmt.Sprintf("%d/files/%s", userID, uuid)` pattern and are reached from `DownloadFile` and `DeleteFile`. The only middleware on these routes is `RequireAuth`, which checks a valid JWT but no role, so an ordinary (non-admin) account is enough.

The written bytes are AES-encrypted with the attacker's own key, so the content cannot be chosen - this is destruction and denial of service, not content injection.

## Proof of concept

Reproduced against the published `phitux/dailytxt:2.7.0` image, default config, as an ordinary registered user.

```sh
# log in as any user, keep the session cookie
curl -s -c c.txt -X POST http://HOST/api/users/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"attacker","password":"attackerpw"}'

echo data > payload.bin

# overwrite the account database
curl -s -b c.txt -X POST http://HOST/api/logs/uploadFile \
  --form-string day=1 --form-string month=1 --form-string year=2026 \
  --form-string 'uuid=../../users.json' \
  -F 'file=@payload.bin'
# -> {"success":true}; data/users.json is now AES bytes, not JSON
```

After this request every login and every registration returns HTTP 500, because `GetUsers` can no longer decode `users.json`. The same call with `uuid=../../2/2026/01.json` overwrites user 2's January log, and `uuid=../../pwned` drops a file at the data-directory root.

## Impact

Any authenticated user can overwrite or delete any file the server process can write, which on a default install is at least the whole data volume. Overwriting `users.json` takes the instance down for everyone and destroys the stored password hashes and wrapped encryption keys; targeting `<userID>/<year>/<month>.json` or `<userID>/files/<uuid>` destroys another user's entries and attachments across the tenant boundary. DailyTxT is multi-user by design, so the attacker is an ordinary second account.
