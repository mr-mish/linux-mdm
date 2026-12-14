# Device and user lifecycles

Every device and every user has a lifecycle state, and every change to
it lands on a timeline. Devices belong to users, and what happens to a
user's devices when the user leaves is a setting.

## Device states

| State | How a device gets there | What it means |
| --- | --- | --- |
| `prestaged` | An admin adds a pre-stage record (serial, machine ID or hostname) | Not a device yet. The first enrollment that matches claims the record. |
| `enrolled` | The agent enrolls | Managed and checking in. |
| `inactive` | No check-in for `inactive_days` (default 14) | Still managed; a flag for follow-up. |
| `lost` | Lost mode is turned on | Still managed. The agent keeps every session locked and shows a message and phone number until Lost mode is turned off. |
| `revoked` | Revoke | The device certificate stops working. |
| `retired` | Retire action | Managed settings removed, agent unenrolled. The record and its history stay. |
| `replaced` | The same machine enrolled again | This record hands over to the new one (`replaced_by`). |

A deleted device is gone from the device list; its history stays in the
audit log. Only a retired, revoked or replaced record can be deleted.

Devices that need an admin's attention, such as one whose owner was
deprovisioned, carry a `review_reason` ("needs review"). Assigning the
device to someone else, or *Review done*, clears it.

### Pre-staging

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

### Re-enrollment

When a machine enrolls again (a reinstall, or after a retire) with the
same machine ID, the new record takes over from the old one: user
(unless `reenroll_keep_user` is off), ownership, asset tag, review flag,
Lost mode and static groups. The old record becomes `replaced`, is
revoked if it wasn't, and the device timeline shows both records.

A record that is connected at that moment is left alone: it is another
machine with the same machine ID, typically a VM cloned without
resetting `/etc/machine-id`. The audit log notes the duplicate.

### Lost mode

Lost mode (`lost_mode` action, with an optional message and phone
number; the defaults are lifecycle settings) turns a device into a
brick for anyone without root, until `clear_lost_mode`:

- every desktop session is locked, and locked again within seconds if
  someone unlocks it;
- new logins are refused with the message, through `/etc/nologin`
  (pam_nologin: the login screen, TTYs and SSH, except for root);
- desktop sessions get the message as a notification every few minutes.

The agent keeps Lost mode across reboots, and an offline device gets the
command when it connects. Retiring the device ends Lost mode; revoking it
does not (a revoked lost device stays locked). A `/etc/nologin` the agent
did not write is left alone. Agents before 0.13.0 don't know Lost mode
and report the action as failed; the server still shows the device as
lost.

## Who logs in

Agents from 0.13.0 report `login.users` (users logged in now) and
`login.last_user` (the console user now, or the last one seen). The
device shows the last user, and an unassigned device suggests the
directory user it matches (same user name, or the part of the user name
or email before `@`; root and deprovisioned users never match). With the
`auto_assign` setting on, an unassigned device is given to that user as
soon as they log in; turning the setting on also assigns the unassigned
devices that already reported a matching login. Both fields work in smart groups.

They also report the hardware serial (`device.serial`): DMI on PCs and
VMs, the device tree on a Raspberry Pi. Placeholders such as "To Be
Filled By O.E.M." are ignored.

## User states

| State | How a user gets there | What it means |
| --- | --- | --- |
| `invited` | Created with an invite, or sent one, and has no password yet | Can own devices. Signs in after setting a password from the invite link. |
| `active` | Default; invite accepted; Okta pushes them | Signs in if they have a role; can own devices. |
| `suspended` | An admin suspends them, or switches *Active* off | Can't sign in; sessions end. Devices are untouched. Reversible. |
| `deprovisioned` | Okta deactivates or deletes them, or an admin deprovisions them | Can't sign in; can't be given devices; the offboarding rule runs on their devices. The record stays. |

Invite links work once, for 7 days, at `/#/invite/<token>` in the
console. A new invite replaces the old one.

Okta (SCIM) deactivation deprovisions the user, and reactivation in Okta
brings them back. A user Okta deletes stays in the console as
deprovisioned (marked deleted by the identity provider) and SCIM no
longer sees them; if Okta pushes the same user name again, the same
record comes back. Only Okta can reactivate an Okta user it deprovisioned.

An admin can delete a user for good once they own no devices.

## Offboarding

Lifecycle setting `offboarding` decides what happens to a deprovisioned
user's managed devices:

| Value | Effect |
| --- | --- |
| `none` | Nothing. |
| `flag` (default) | The device needs review: "Owner ann was deprovisioned on 2026-12-20". |
| `lost_mode` | Needs review, and Lost mode with the default message. |
| `retire` | Needs review, and a retire action (managed settings removed, agent unenrolled). |

The device keeps its user, so it's clear whose it was; reassigning it
clears the review flag. Reactivating the user doesn't undo a retire.

## Assignments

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

## Smart group fields

| Field | Value |
| --- | --- |
| `device.state` | `enrolled`, `inactive` or `lost` (other states aren't managed) |
| `device.ownership` | `company`, `personal` or `shared` |
| `device.asset_tag`, `device.serial` | text |
| `device.needs_review`, `device.lost` | `true` or `false` |
| `user.state` | the owner's state |
| `login.users`, `login.last_user` | who is logged in, who logged in last |

## Settings

`GET|PUT /v1/admin/settings/lifecycle` (admin to change; a PUT changes
only the fields it names), or `mdmctl lifecycle show|set`:

| Setting | Default |
| --- | --- |
| `inactive_days` | 14 (0 turns it off) |
| `offboarding` | `flag` |
| `lost_message` | "This device is locked by IT. Please return it." |
| `lost_phone` | empty |
| `reenroll_keep_user` | `true` |
| `auto_assign` | `false` |

## In the console

- **Devices**: each device shows its state (inactive, lost, needs review)
  and the list filters by them. Retired, revoked and replaced records
  are listed under Removed devices; open one to delete it.
- **Device page**: Lost mode (with the message and phone number) and
  Found, ownership and asset tag, serial, last login with a one-click
  assign of the matching user, the review banner, and the device's
  history across re-enrollments.
- **User page**: state, invite link, Suspend, Activate, Deprovision
  (it says what the offboarding rule will do), their devices and history.
  A new user can get an invite link straight away. The person opens it,
  sets a password and is signed in.
- **Lifecycle page**: pre-stage records (add, edit, delete), CSV imports
  of pre-stage records and assignments with a dry run, and the settings.

## API

- `GET /v1/admin/devices/{id}/timeline` → `{records, events}`
- `PUT /v1/admin/devices/{id}/details` `{ownership?, asset_tag?}`
- `DELETE /v1/admin/devices/{id}/review`, `DELETE /v1/admin/devices/{id}`
- `POST /v1/admin/devices/{id}/actions` `{action: "lost_mode", message?, phone?}` or `{action: "clear_lost_mode"}`
- `GET|POST /v1/admin/prestage`, `GET|PUT|DELETE /v1/admin/prestage/{id}`, `POST /v1/admin/prestage/import` `{csv, dry_run}`
- `POST /v1/admin/assignments/import` `{csv, dry_run}`
- `POST /v1/admin/users/{id}/invite|suspend|activate|deprovision` (admin), `GET /v1/admin/users/{id}/timeline`
- `POST /v1/admin/users` `{..., invite: true}` returns the invite link once
- `POST /v1/auth/invite` `{token, password}` → a sign-in like `/v1/auth/login`
- `DELETE /v1/admin/users/{id}` is refused while the user owns devices
