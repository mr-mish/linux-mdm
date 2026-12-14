# YAML files

Everything you can build in the console can also live in a YAML file in Git and be applied with `mdmctl`. There are five kinds of file. Each is applied by name: applying a file whose `name` already exists replaces that object.

| Kind | Apply with | Explained in |
| --- | --- | --- |
| Profile | `mdmctl profile apply -f FILE` | [Profiles](../configuration/profiles.md) |
| Group | `mdmctl group apply -f FILE` | [Groups](../configuration/groups.md) |
| Extension attribute | `mdmctl attribute apply -f FILE` | [Extension attributes](../configuration/extension-attributes.md) |
| Script | `mdmctl script apply -f FILE` | [Scripts](../automation/scripts.md) |
| Policy | `mdmctl policy apply -f FILE` | [Policies](../automation/policies.md) |

Working examples of every kind are in [`examples/`](https://github.com/mr-mish/linux-mdm/tree/main/examples). Names are up to 63 lower-case letters, digits and dashes (extension attributes use underscores instead of dashes).

## Profile

```yaml
name: baseline
enforcement: remediate          # remediate (default) or report
assign_to: all                  # optional: all, group:NAME, a device ID or hostname, or a list
exclude: [group:kiosks]         # optional, same forms; exclusions win
declarations:
  - domain: security.firewall   # one declaration per domain
    identifier: com.example.fw  # optional
    settings:
      enabled: true
      default_incoming: deny
```

| Field | Notes |
| --- | --- |
| `name` | Required. |
| `enforcement` | `report` only reports drift; `remediate` also fixes it. |
| `assign_to`, `exclude` | When present, `apply` also sets the assignment. When absent, the existing assignment stays. |
| `declarations[].domain` | One of the 17 domains. Each domain at most once per profile. |
| `declarations[].settings` | The domain's settings. Every key, type, limit and default is on the [restriction reference](./restrictions.md). Keys you leave out are not managed. |
| `declarations[].identifier` | Optional; defaults to `com.linuxmdm.<profile>.<domain>`. |

Export any profile, including one built in the console, with `mdmctl profile export NAME`. The console's YAML tab shows the same text.

## Group

```yaml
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

| Field | Notes |
| --- | --- |
| `smart` | `true`: membership comes from `criteria`. `false`: a static group of `members`. |
| `criteria[]` | `field`, `operator`, `value`, and `and_or` (`and` or `or`, joining it to the row before), `open` / `close` for brackets. Up to 50 rows. `mdmctl inventory fields` lists the fields. See [operators](../configuration/groups.md#operators). |
| `members` | Static groups: device IDs or hostnames. |

## Extension attribute

```yaml
name: uptime_days
description: Days since the last reboot
data_type: integer              # string, integer or date
input_type: script              # script, text or popup
script: |
  #!/bin/sh
  echo "<result>$(awk '{print int($1/86400)}' /proc/uptime)</result>"
```

| Field | Notes |
| --- | --- |
| `data_type` | Decides which operators smart groups offer. |
| `input_type` | `script` runs on every device about hourly; `text` and `popup` are set per device by an admin (`mdmctl attribute set`). |
| `script` | For `script` attributes. Prints the value, optionally inside `<result></result>`. |
| `choices` | For `popup` attributes. |
| `enabled` | Optional, default `true`. A disabled script attribute stops running. |

## Script

```yaml
name: cleanup-tmp
category: Maintenance
notes: Deletes old files from /tmp and /var/tmp.
parameters: [Days to keep]      # labels for $4 to $11
timeout_seconds: 300            # default 600, at most 7200
os: [ubuntu, debian, fedora]    # optional: only on these os.id values
file: cleanup-tmp.sh            # or script: | with the body inline
```

| Field | Notes |
| --- | --- |
| `script` or `file` | The body inline, or a file path relative to the YAML file. At most 256 KB. |
| `parameters` | Up to 8 labels, for `$4` to `$11`. |
| `os` | Limits the script to these `os.id` values. |

## Policy

```yaml
name: nightly-cleanup
enabled: true                   # optional, default true
category: Maintenance
triggers: [check_in]            # check_in, startup, login, network, enrollment, custom
custom_event: reset-browser     # with the custom trigger
frequency: daily                # once_per_computer (default), once_per_user_per_computer,
                                # once_per_user, daily, weekly, monthly, ongoing
scope:
  targets: [all]                # all, group:NAME, device IDs or hostnames
  exclusions: [group:kiosks]
packages:
  - action: install             # install or remove
    names: [curl, htop]
    by_family: {debian: [vim], fedora: [vim-enhanced]}
scripts:
  - name: cleanup-tmp
    priority: after             # before or after the other payloads
    parameters: {4: "7"}
files:
  kill: [firefox]
  delete: [/var/tmp/browser-cache]
  command: echo done
maintenance:
  update_inventory: true
retry:
  attempts: 2                   # 1 to 10
  on: check_in                  # check_in or trigger
limits:
  days: [mon, tue, wed, thu, fri]
  start: "22:00"                # device time; an end before the start spans midnight
  end: "06:00"
  networks: [10.1.0.0/16]
  wired_only: true
  active_from: 2026-12-01T00:00:00Z
  active_until: 2027-01-31T00:00:00Z
```

Triggers, frequencies, payload order, retries and limits are explained on [Policies](../automation/policies.md).

## Tips

- Keep the files in Git and apply them from CI with an operator's session token or the owner token (`MDM_URL`, `MDM_ADMIN_TOKEN`; see [mdmctl](../install/mdmctl.md)).
- `apply` validates on the server: you get the same errors as the console, naming the field.
- Applying a profile bumps the version of every declaration that changed, and only those reach devices again.
