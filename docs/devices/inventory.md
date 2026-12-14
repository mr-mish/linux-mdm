# Inventory

Every device reports facts about itself as typed **status items**: on change, after every reconnect, and as a full snapshot once a day. The server adds its own fields about the device record and its user. All of them show on the device page and can be used in [smart group](../configuration/groups.md) criteria. `mdmctl inventory fields` lists every field the fleet reports today, with its type and the operators that fit.

## Reported by the agent

Base facts, every reconcile:

| Field | Example | Notes |
| --- | --- | --- |
| `os.id` | `ubuntu`, `debian`, `fedora` | `ID` from `/etc/os-release` |
| `os.version` | `24.04` | `VERSION_ID` |
| `os.pretty_name` | `Ubuntu 24.04.1 LTS` | |
| `os.kernel` | `6.8.0-49-generic` | |
| `os.arch` | `amd64`, `arm64` | |
| `device.hostname` | `pi-kitchen` | |
| `device.serial` | `PF3ABC12` | DMI on PCs and VMs, the device tree on a Pi; placeholders like "To Be Filled By O.E.M." are dropped. From agent 0.13.0. |
| `agent.version` | `0.15.0` | |
| `login.users` | `ann, bob` | Users with a logged-in session now (desktop or SSH), sorted. From 0.13.0. |
| `login.last_user` | `ann` | The console user now, or the last one seen (kept across restarts). From 0.13.0. |

Facts from plugins, whether or not a profile manages them:

| Field | From |
| --- | --- |
| `os.family` | packages (`debian` or `fedora`) |
| `firewall.active`, `firewall.backend` | firewall (`ufw` or `firewalld`) |
| `ssh.server_installed`, `ssh.permit_root_login`, `ssh.password_authentication` | SSH |
| `desktop.gnome` | screen lock (GNOME present) |
| `hardware.usb_storage_loaded`, `hardware.bluetooth_loaded`, `hardware.webcam_loaded` | peripherals |
| `accounts.password_quality_enabled`, `accounts.password_max_days` | passwords |
| `accounts.lockout_enabled` | lockout |
| `kernel.aslr`, `kernel.randomize_va_space`, `network.ip_forward` | kernel |
| `updates.automatic` | automatic updates |
| `disk.root_encrypted` | encryption check |
| `security.mac` | SELinux / AppArmor, as `selinux:enforcing`, `apparmor:enabled` and so on, or `none` |

Extension attributes: `ea.NAME` for each [extension attribute](../configuration/extension-attributes.md), from a script on the device or a value an admin set.

## Added by the server

| Field | Type | Meaning |
| --- | --- | --- |
| `device.id` | string | `dev_…` |
| `device.enrolled_at`, `device.last_check_in` | date | |
| `device.state` | string | `enrolled`, `inactive` or `lost` |
| `device.ownership` | string | `company`, `personal`, `shared` |
| `device.asset_tag` | string | |
| `device.needs_review`, `device.lost` | boolean | |
| `compliance.issues` | integer | How many of the device's declarations are `drifted`, `failed` or `conflict` |
| `user.username`, `user.email`, `user.full_name`, `user.department`, `user.title` | string | The device's primary user |
| `user.groups` | string | The user's groups, joined by `, ` (use *like*) |
| `user.active` | boolean | |
| `user.state` | string | `invited`, `active`, `suspended`, `deprovisioned` |

## Crypto posture

On every connection the server also records how the device connected: TLS version, cipher and key exchange group (and whether it is post-quantum), the device certificate's algorithm, the server certificate algorithm the agent saw, the pinned ML-DSA-87 root, and the agent's FIPS mode and module. The device page shows these under **Certificates**, **Profile signing** and the TLS line. See [Post-quantum and FIPS](../security/post-quantum.md#check-a-device).

## Types and operators

Field types decide which operators smart group criteria offer:

| Type | Operators |
| --- | --- |
| string | is, is not, like, not like, matches regex, does not match regex |
| integer | is, is not, greater than, less than |
| date | before, after, more than x days ago, less than x days ago |
| boolean | is, is not |

Fields the agent reports get their type from their values (`true`/`false` is boolean, whole numbers are integers, RFC 3339 times are dates). Extension attributes have the type you give them.

## Freshness

- Items are sent when their value changes, at most every reconcile (5 minutes by default) or straight after a bundle arrives.
- Extension attribute scripts run about once an hour, and again a minute later after a failure.
- A policy with **Update inventory** in its maintenance payload reruns the attribute scripts and sends a full report at the end of its run.
- A full snapshot goes out after every reconnect and once a day.
