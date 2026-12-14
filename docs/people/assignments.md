# Assignments and pre-staging

Every device can have a **primary user**, an **ownership** type and an **asset tag**. You can set them one device at a time, in bulk from CSV, automatically from who logs in, or before the device even arrives with a pre-stage record.

## Assign devices to users

A device has one user (its primary user), an ownership type (`company`,
`personal`, `shared`) and an asset tag. Assign by device in the console
or `mdmctl devices assign`, or in bulk from CSV:

```csv
device,user,ownership,asset_tag
lab-pi-07,ann@example.com,shared,IT-0107
dev_3f9a1c2b4d5e6f708192,none,,
```

`device` is a device ID, hostname or serial; `user` is a user ID, user
name or email, `none` to clear, or empty to keep. Empty ownership and
asset tag keep theirs.

Every assignment change is on the device's timeline and the user's
timeline.

### Automatic assignment from logins

Agents from 0.13.0 report `login.users` and `login.last_user`. An unassigned device suggests the directory user who matches its last login (same user name, or the part of the user name or email before `@`; root and deprovisioned users never match), with a one-click assign on the device page. With the lifecycle setting `auto_assign` on, the device is given to that user as soon as they log in, and turning the setting on also assigns the unassigned devices that already reported a matching login.

## Pre-staging

Make a record before a device arrives: match it by serial number,
machine ID (`/etc/machine-id`) or hostname, and give it a user,
ownership (company, personal or shared), an asset tag and static device
groups. When a device enrolls, the server picks the first unclaimed
record that matches by serial, then machine ID, then hostname, and the
device starts out with all of it, so its profiles and policies are ready
on first check-in.

Import many at once from CSV (`mdmctl prestage import FILE.csv`, or the
API with `dry_run` to check first):

```csv
serial,machine_id,hostname,user,ownership,asset_tag,groups,note
PF3ABC12,,,ann@example.com,company,IT-0042,finance;laptops,
,,pi-lab-07,,shared,,lab,Raspberry Pi in the lab
```

Agents from 0.13.0 report the hardware serial. Older agents only match
by machine ID or hostname.

### Pre-stage records in the console and CLI

- **Lifecycle** page: add, edit and delete records; import CSV with a dry run first.
- `mdmctl prestage list`, `mdmctl prestage add --serial PF3ABC12 --user ann@example.com --ownership company --asset-tag IT-0042 --group finance`, `mdmctl prestage import FILE.csv --dry-run`, `mdmctl prestage delete ID`.

Groups named in a pre-stage record must already exist as static groups (group names are lower-case).

## Know-how

- **Dry-run every CSV.** Both imports report, row by row, what they would do and which rows they can't match, without changing anything.
- **Serials are the best key** for laptops and PCs. VMs often have no useful serial; use the hostname you'll give them, or the machine ID if you clone from a template that resets it.
- **Assignment drives scope.** Smart groups on `user.department`, `user.groups` or `device.ownership` make profiles follow people: assign Ann's laptop to Ann and it gets Finance's profiles.
- **Ownership matters for leavers.** Combine `device.ownership is personal` with a lighter [offboarding](./lifecycle.md#offboarding) approach for BYOD.

## API

- `PUT /v1/admin/devices/{id}/user` `{user_id}` (empty clears; a deprovisioned user is refused)
- `PUT /v1/admin/devices/{id}/details` `{ownership?, asset_tag?}`
- `POST /v1/admin/assignments/import` `{csv, dry_run}`
- `GET|POST /v1/admin/prestage`, `GET|PUT|DELETE /v1/admin/prestage/{id}`, `POST /v1/admin/prestage/import` `{csv, dry_run}`
