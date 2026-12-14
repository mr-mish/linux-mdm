# Extension attributes

Extension attributes add your own fields to device inventory, as in Jamf Pro. Each one appears as `ea.NAME` on the device page, in `mdmctl devices show`, and in smart group criteria.

## Three kinds

| Input type | Value comes from | Use it for |
| --- | --- | --- |
| `script` | A script every device runs as root about once an hour | Anything the device can tell you: uptime, a config value, whether an app is installed, battery health |
| `text` | An admin types it per device | Free-form facts: location, cost centre, notes |
| `popup` | An admin picks from a list per device | Controlled values: department, site, tier |

Each has a data type, `string`, `integer` or `date`, which decides the operators smart groups offer ([operators](./groups.md#operators)). Integers must be whole numbers; dates look like `2026-12-31` or `2026-12-31 18:00:00`.

## Script attributes

```yaml
# mdmctl attribute apply -f examples/attributes/uptime-days.yaml
name: uptime_days
description: Days since the last reboot
data_type: integer
input_type: script
script: |
  #!/bin/sh
  echo "<result>$(awk '{print int($1/86400)}' /proc/uptime)</result>"
```

How the agent runs them:

- As root, with the interpreter from the `#!` line (`/bin/sh` without one), from a private temporary file.
- With a 30-second time limit. Scripts are at most 64 KB.
- When the script is new or changed, and then about once an hour. A failed run is tried again a minute later.
- The value is the text inside `<result></result>` if the output has it (as Jamf Pro scripts print it), otherwise the whole output, trimmed. Jamf extension attribute scripts usually work unchanged.
- The scripts travel to devices inside the signed bundle (in a reserved profile, `_inventory`, that admins don't see), so a device runs only scripts the tenant signed.
- A policy with **Update inventory** reruns them at the end of its run.

Good script attributes are quick, read-only and print one value. Examples:

```sh
#!/bin/sh
# Is Docker installed? (string: yes/no)
command -v docker >/dev/null && echo yes || echo no
```

```sh
#!/bin/sh
# Free space on / in GB (integer)
df -BG --output=avail / | tail -1 | tr -dc 0-9
```

```sh
#!/bin/sh
# Last successful apt update (date)
stat -c %y /var/lib/apt/periodic/update-success-stamp 2>/dev/null | cut -d. -f1
```

## Text and pop-up attributes

```yaml
# mdmctl attribute apply -f examples/attributes/department.yaml
name: department
description: Team that owns the device
data_type: string
input_type: popup
choices: [Engineering, Sales, Support, Finance]
```

Set values on the device page, or:

```sh
mdmctl attribute set pi-kitchen department Engineering
```

A pop-up value must be one of its choices; a script attribute can't be set by hand. A change re-evaluates smart groups straight away.

## Rules

- Names are lower-case letters, digits and underscores, up to 63 characters.
- `enabled: false` keeps an attribute and its values but stops scripts running.
- An attribute used by a smart group can't be deleted ("attribute … is used by smart group …; change their criteria first").

## API and CLI

```sh
mdmctl attribute list
mdmctl attribute apply -f FILE.yaml
mdmctl attribute set DEVICE NAME VALUE
mdmctl attribute delete NAME
```

| Request | Role |
| --- | --- |
| `GET /v1/admin/attributes`, `GET /v1/admin/attributes/{name}` | viewer |
| `PUT /v1/admin/attributes/{name}` `{description, data_type, input_type, script, choices, enabled}` | operator |
| `DELETE /v1/admin/attributes/{name}` | operator |
| `PUT /v1/admin/devices/{id}/attributes/{name}` `{value}` | operator |
