# Policies

A **policy** is work the agent runs on its own when a trigger fires, as often as its frequency allows, on the devices in its scope. Where a [profile](../configuration/profiles.md) says how a device should *be*, a policy says what a device should *do*: run scripts, install or remove packages, clean up files, kill processes, refresh inventory. The model follows Jamf Pro closely.

```yaml
# mdmctl policy apply -f examples/policies/nightly-cleanup.yaml
name: nightly-cleanup
category: Maintenance
enabled: true                 # default
triggers: [check_in]
frequency: daily
scope:
  targets: [all]
  exclusions: [group:kiosks]
scripts:
  - name: cleanup-tmp
    priority: after
    parameters: {4: "7"}      # $4 = 7 days
maintenance:
  update_inventory: true
retry:
  attempts: 2
  on: check_in
limits:
  start: "22:00"              # device time; an end before the start spans midnight
  end: "06:00"
```

## Triggers

A policy has one or more triggers. When one fires, every enabled policy in scope with that trigger is considered, and each runs if its frequency, retry state and limits allow.

| Trigger | Fires | Notes |
| --- | --- | --- |
| `check_in` | On the recurring check-in timer | Every 15 minutes by default; the server's `--check-in` sets `5m`, `15m`, `30m` or `60m` for the fleet. The first check-in after the agent starts comes within a minute or so, spread out so a fleet that restarts together doesn't run everything at once. |
| `startup` | Once after the device boots | The agent compares the kernel's boot ID with the last one it saw. |
| `login` | When a new logind user session appears | Desktop or SSH. `$3` is the user who logged in. Checked every few seconds. |
| `network` | When the device's addresses change | A new address or one going away, once the new state has held for a moment, so a flapping link fires once. |
| `enrollment` | Once, when the policy first reaches a newly enrolled device | Only within 24 hours of enrolling, so adding a policy later doesn't run it on old devices. |
| `custom` | `sudo mdm-agent policy --event NAME` | Needs `custom_event: NAME` (letters, digits, dots, dashes, underscores). Call it from a script, a desktop launcher or by hand. |

Plain `sudo mdm-agent policy` runs the check-in policies that are due now, like `jamf policy`.

## Frequencies

| Frequency | Runs |
| --- | --- |
| `once_per_computer` (default) | Once on each device |
| `once_per_user_per_computer` | Once for each user on each device (needs a logged-in user) |
| `once_per_user` | Once for each user, across all devices |
| `daily`, `weekly`, `monthly` | Again after 24 hours, 7 days, 30 days |
| `ongoing` | Every time a trigger fires |

**As in Jamf, a failed run counts as a run.** A failed once-per-computer policy doesn't run again until you flush it or give it a retry.

## Retry

```yaml
retry:
  attempts: 3          # 1 to 10 more tries after the first failure
  on: check_in         # at the next check-ins, or: trigger (the next times one of its triggers fires)
```

The run log says which attempt failed and when the agent gives up.

## Limits

Limits restrict when and where a policy runs. Outside them a trigger is ignored, and the next trigger inside them runs the policy.

```yaml
limits:
  days: [mon, tue, wed, thu, fri]
  start: "09:00"                 # device's local time
  end: "17:00"                   # an end before the start spans midnight
  networks: [10.1.0.0/16]        # device must have an address in one of these
  wired_only: true               # only on a wired (Ethernet) connection
  active_from: 2026-12-01T00:00:00Z
  active_until: 2026-12-31T23:59:59Z
```

## Payloads, in the order they run

1. **Scripts marked `before`**, from the [library](./scripts.md), with this policy's `$4`–`$11` values.
2. **Packages**: install or remove with apt or dnf. Names for every device, plus names per distro family:

   ```yaml
   packages:
     - action: install
       names: [curl, htop]
       by_family:
         debian: [vim]
         fedora: [vim-enhanced]
   ```

3. **Files and processes**:

   ```yaml
   files:
     kill: [firefox, chrome]            # by exact process name
     delete: [/var/tmp/browser-cache]   # absolute paths, never /
     command: echo "browsers closed for $(hostname)"   # /bin/sh -c, as root
   ```

4. **Scripts marked `after`**.
5. **Maintenance**: `update_inventory: true` reruns extension attribute scripts and sends a full inventory report.

Scripts marked **`reboot`** wait for the device's next startup and are reported as a separate startup run.

A failed step marks the run failed and is logged with `ERROR:`; later steps still run.

## Run logs

Every run reports its policy, version, trigger, user, status (`succeeded` or `failed`), start and end, and output of up to 64 KB, with a section per step:

```text
== Packages: install curl htop vim
...
== Script set-motd (after)
motd set for pi-kitchen
Script set-motd exited 0
```

Read them on the policy's **Logs** tab and the device page's **Run history** (expand a run for its output), or:

```sh
mdmctl policy runs onboarding --device pi-kitchen --output
mdmctl policy show onboarding        # definition and last runs
```

Runs made while a device was offline are queued and sent when it reconnects.

## Flush

Flushing clears a policy's run history, so policies that already ran (or failed) run again at their next trigger:

```sh
mdmctl policy flush onboarding                       # every device
mdmctl policy flush onboarding --device pi-kitchen   # one device
```

Or **Flush** on the policy page or a device page. Flushes are in the audit log.

## Examples

Onboarding on new devices:

```yaml
name: onboarding
category: Setup
triggers: [enrollment, check_in]
frequency: once_per_computer
scope: {targets: [all]}
packages:
  - action: install
    names: [curl, htop]
    by_family: {debian: [vim], fedora: [vim-enhanced]}
scripts:
  - name: set-motd
    priority: after
    parameters: {4: "Acme Corp", 5: "help@acme.example"}
```

On-demand fix for the help desk:

```yaml
name: browser-reset
category: Support
triggers: [custom]
custom_event: reset-browser
frequency: ongoing
scope: {targets: [all]}
files:
  kill: [firefox, chrome]
  delete: [/var/tmp/browser-cache]
```

Then on the device: `sudo mdm-agent policy --event reset-browser -v`.

## Rules the server checks

- At least one trigger; a `custom` trigger needs `custom_event`, and `custom_event` needs the `custom` trigger.
- Package actions are `install` or `remove`; `by_family` keys are `debian` and `fedora`; package names must look like package names.
- Script references must exist; priorities are `before`, `after`, `reboot`; at most 8 parameters.
- Paths to delete must be absolute and not `/`; process names must be plain names.
- Retry attempts 1 to 10, on `check_in` or `trigger`; days `mon`…`sun`; times like `18:30`; networks in CIDR form.

## How policies reach devices

The server puts each policy in scope into the device's signed bundle as a management declaration, with its scripts' bodies resolved, the check-in interval, and any flush time. The agent keeps a ledger of runs (`policy-ledger.json`) to apply frequencies and retries, so policies keep working offline. A policy's version goes up whenever it changes.

## API

| Request | Role |
| --- | --- |
| `GET /v1/admin/policies`, `GET /v1/admin/policies/{name}` | viewer |
| `PUT /v1/admin/policies/{name}` `{enabled, category, triggers, custom_event, frequency, targets, exclusions, spec, retry, limits}` | operator |
| `DELETE /v1/admin/policies/{name}` | operator |
| `POST /v1/admin/policies/{name}/flush` `{device}` | operator |
| `GET /v1/admin/policies/{name}/runs`, `GET /v1/admin/devices/{id}/policy-runs` | viewer |
