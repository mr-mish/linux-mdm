# Scripts

The script library holds the scripts your [policies](./policies.md) run. A script is written once, with labels for its parameters, and each policy that uses it fills in its own values, as in Jamf Pro.

## A script

```yaml
# mdmctl script apply -f examples/scripts/set-motd.yaml
name: set-motd
category: Branding
notes: Writes the login message of the day.
parameters: [Company name, Support contact]     # labels for $4 and $5
os: [ubuntu, debian, fedora]                    # optional: only on these os.id values
timeout_seconds: 300                            # optional: default 10 minutes, at most 2 hours
script: |
  #!/bin/sh
  cat > /etc/motd <<MOTD
  This device is managed by ${4:-IT}. Help: ${5:-your IT team}.
  MOTD
  echo "motd set for $2"
```

The body can be inline (`script: |`) or in a file next to the YAML (`file: cleanup-tmp.sh`), which keeps it editable with normal tools:

```yaml
name: cleanup-tmp
category: Maintenance
notes: Deletes old files from /tmp and /var/tmp.
parameters: [Days to keep]
timeout_seconds: 300
file: cleanup-tmp.sh
```

In the console: **Scripts → New script**, with an editor, the parameter labels, OS limits and time limit.

## How scripts run

- **As root**, on the device, when a policy that uses them runs.
- **With the interpreter from the `#!` line**, with at most one argument as Linux allows (`#!/usr/bin/env python3`, `#!/bin/bash -e`); `/bin/sh` without one.
- **With Jamf-style arguments:**

  | Argument | Value |
  | --- | --- |
  | `$1` | `/` (the target drive, kept for Jamf compatibility) |
  | `$2` | the device's hostname |
  | `$3` | the user: the one logging in for login policies, otherwise the console user, or empty |
  | `$4` to `$11` | the values the policy sets, by position; empty keeps the position |

- **With a time limit**, 10 minutes by default (`timeout_seconds` up to 7200). A script that runs over is stopped and the run fails.
- **Exit code 0 is success.** Anything else marks the policy run failed; the policy's other payloads still run.
- **Output** (stdout and stderr together) goes into the policy run log, up to 64 KB per run.
- **OS limits**: a script with `os` set is skipped, with a note in the log, on devices whose `os.id` isn't listed.

Scripts travel inside the device's signed bundle, resolved by the server into each policy, so a device only runs script text the tenant's signing key signed. Changing a script reaches every device whose policies use it straight away.

## Rules

- Names are lower-case letters, digits and dashes.
- At most 256 KB, no NUL bytes, at most 8 parameter labels.
- A script a policy uses can't be deleted ("the script is used by …").

## Writing good scripts

- **Make them idempotent.** Frequencies and retries mean a script can run more than once. Check before you change.
- **Fail loudly.** `set -eu` in shell, and a clear message before `exit 1`, make the run log useful.
- **Use parameters** for anything that differs between uses, rather than copies of the script.
- **Don't block on input.** There's no terminal; use `DEBIAN_FRONTEND=noninteractive` for apt, `-y` for dnf.
- **Mind the distro.** Use `os` limits or branch on `/etc/os-release`; for packages, prefer the policy's packages payload, which knows apt and dnf.
- **Long jobs** belong in a script with a larger `timeout_seconds`, or in a systemd unit the script starts.
- **Porting from Jamf**: `$1`–`$11` match. macOS-only commands don't, of course. `jamf recon` becomes the policy's **Update inventory**; `jamf policy -event X` becomes `mdm-agent policy --event X`.

## API and CLI

```sh
mdmctl script list
mdmctl script show NAME
mdmctl script apply -f FILE.yaml
mdmctl script delete NAME
```

| Request | Role |
| --- | --- |
| `GET /v1/admin/scripts`, `GET /v1/admin/scripts/{name}` | viewer |
| `PUT /v1/admin/scripts/{name}` `{category, notes, body, parameters, timeout_seconds, os_ids}` | operator |
| `DELETE /v1/admin/scripts/{name}` | operator |
