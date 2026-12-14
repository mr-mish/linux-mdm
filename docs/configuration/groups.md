# Groups and scope

Profiles and policies reach devices through their **scope**: a list of targets and a list of exclusions. Groups make scope follow your fleet instead of a list of hostnames.

## Scope

Each entry of a scope is one of:

| Entry | Means |
| --- | --- |
| `all` | Every managed device |
| `group:NAME` | Every member of a static or smart group |
| a hostname or device ID | That device |

A device is in scope when it matches any target and no exclusion. **An exclusion always wins.**

```yaml
# profile file
assign_to: [group:engineering-ubuntu, pi-kitchen]
exclude: [group:kiosks]

# policy file
scope:
  targets: [all]
  exclusions: [group:kiosks]
```

```sh
mdmctl profile assign baseline --all --exclude-group kiosks
mdmctl profile assign lockdown --group engineering --device pi-lab-07 --exclude-device dev_3f9a…
```

In the console: **Assign to** → All devices or Selected groups and devices, and **Except**. The server checks every entry exists when you save; a hostname that matches more than one device has to be given by ID.

A group used in a scope can't be deleted ("group … is used by profile …; change their scope first"), and the same goes for groups used by policies.

## Static groups

A static group holds the devices you list, by hostname or device ID.

```yaml
# mdmctl group apply -f examples/groups/kiosks.yaml
name: kiosks
description: Front desk machines
smart: false
members: [frontdesk-1, frontdesk-2]
```

In the console: **Groups → New group**, choose static and pick devices. Pre-stage records can put new devices straight into static groups ([pre-staging](../people/assignments.md#pre-staging)).

Group names are lower-case letters, digits and dashes, up to 63 characters. A group can't switch between static and smart; make a new one.

## Smart groups

A smart group holds the devices whose inventory matches its criteria. Membership is recomputed:

- whenever a device reports status or inventory,
- whenever the group, an extension attribute value, a user, a user group or an assignment changes,
- and every 5 minutes, for date criteria that change with time.

A change in membership pushes new bundles to the devices that joined or left straight away, so a profile scoped to a smart group follows the fleet without anyone touching it.

```yaml
# mdmctl group apply -f examples/groups/engineering-ubuntu.yaml
name: engineering-ubuntu
description: Ubuntu devices owned by Engineering
smart: true
criteria:
  - field: ea.department
    operator: is
    value: Engineering
  - and_or: and
    field: os.id
    operator: is
    value: ubuntu
```

The console's group editor shows the matching devices live as you edit the criteria.

### Criteria rows

Each row has, like Jamf Pro:

| Part | Values |
| --- | --- |
| `and_or` | `and` or `or`, joining the row to the one before (ignored on the first row) |
| `open`, `close` | `true` to open or close a bracket on this row |
| `field` | any inventory field: `os.id`, `device.state`, `user.department`, `ea.NAME`, ... ([Inventory](../devices/inventory.md)) |
| `operator` | see below |
| `value` | text, up to 1024 characters |

**"and" binds tighter than "or"**, and brackets group rows. So `A or B and C` means `A or (B and C)`; write `(A or B) and C` with `open: true` on A and `close: true` on B. Up to 50 rows. A smart group with no criteria matches no device, so a new group starts empty.

### Operators

| Operator | For | Behaviour |
| --- | --- | --- |
| `is`, `is not` | text, numbers, booleans | Whole value, case-insensitive, ignoring surrounding spaces |
| `like`, `not like` | text | Contains, case-insensitive |
| `matches regex`, `does not match regex` | text | [Go regular expression](https://pkg.go.dev/regexp/syntax), case-sensitive (add `(?i)` for insensitive); checked on save |
| `greater than`, `less than` | integers | Numeric comparison |
| `before`, `after` | dates | Compared with a date like `2026-12-31` |
| `more than x days ago`, `less than x days ago` | dates | The value is a whole number of days |

A missing field reads as empty, so `ea.department is not Sales` matches devices with no department, and a number or date comparison on a missing field is false.

### Recipes

| Group | Criteria |
| --- | --- |
| Raspberry Pis | `os.arch is arm64` (if no other arm64 devices), or `device.hostname like pi-`. |
| Fedora laptops in Engineering | `os.id is fedora` and `user.department is Engineering` |
| Not checked in for a week | `device.last_check_in more than x days ago 7` |
| Old agents | `agent.version matches regex ^0\.(1[0-3]\|[0-9])\.` |
| Non-compliant | `compliance.issues greater than 0` |
| Unencrypted disks | `disk.root_encrypted is false` |
| Lost or needing review | `device.lost is true` or `device.needs_review is true` |
| Okta admins' devices | `user.groups like MDM Admins` |
| Personal devices | `device.ownership is personal` |
| No login ever seen | `login.last_user is` with an empty value |

## Group API and CLI

```sh
mdmctl group list
mdmctl group show engineering-ubuntu     # criteria and current members
mdmctl group apply -f FILE.yaml
mdmctl group delete NAME
mdmctl inventory fields                  # what criteria can use
```

| Request | Role |
| --- | --- |
| `GET /v1/admin/groups`, `GET /v1/admin/groups/{name}` | viewer |
| `PUT /v1/admin/groups/{name}` `{description, smart, criteria \| members}` | operator |
| `DELETE /v1/admin/groups/{name}` | operator |
| `POST /v1/admin/groups/preview` `{criteria}` → matching devices | viewer |
| `GET /v1/admin/inventory/fields` | viewer |

## Know-how

- **Scope to groups, not to devices.** Device lists go stale; smart groups don't.
- **Exclusion groups are a safety valve.** A static `kiosks` or `no-mdm-changes` group excluded from risky profiles lets you take a device out of scope in one click.
- **Mind conflicts.** Two profiles that configure the same domain must not reach the same device. With smart groups this can happen later, when a device joins a second group; then the profile whose name sorts first wins and the other shows `conflict` on the device. Keep one profile per domain per audience.
- **Watch date criteria.** "More than x days ago" groups change membership as time passes, without any device reporting; the 5-minute refresh catches that.
