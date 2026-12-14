# Profiles

A **profile** is a named set of restrictions (declarations) plus an enforcement level, assigned to devices and groups. It is the main thing you build in linux-mdm. The same profile can be made in the console's form builder or written as a YAML file; the two are interchangeable.

## Anatomy of a profile

```yaml
name: baseline                    # lower-case letters, digits and dashes, up to 63 characters
enforcement: remediate            # or report
assign_to: all                    # optional: all, group:NAME, a device, or a list
exclude: [group:kiosks]           # optional: same forms; an exclusion always wins
declarations:
  - identifier: com.linuxmdm.baseline.firewall   # optional
    domain: security.firewall
    settings:
      enabled: true
      default_incoming: deny
      allow: ["8443/tcp"]
  - domain: security.ssh
    settings:
      permit_root_login: "no"
      password_authentication: false
```

- **name**: the profile's ID. Names starting with `_` are reserved for profiles the server keeps itself.
- **enforcement**: `report` checks and reports drift without touching the device. `remediate` (the default when omitted) also fixes it.
- **declarations**: one per domain. A domain may appear only once in a profile. Each has the domain, its settings, and optionally an identifier; without one it gets `com.linuxmdm.<profile>.<domain>`. Settings you leave out are not managed at all. Every setting of every domain is on the [restriction reference](../reference/restrictions.md).
- **assign_to / exclude**: optional in the file. `mdmctl profile apply` assigns the profile when they are present; otherwise the existing assignment stays.

## Building a profile in the console

1. **Profiles → New profile**. Give it a name, and keep **Report only** for now.
2. **Add a restriction** opens the catalog by category (Network, Peripherals, Desktop, Accounts and login, System hardening, Software, Compliance, Custom). Each domain you add starts from its recommended setting.
3. Each restriction is a form built from the catalog: switches, numbers with their limits and units, choices, lists with suggestions, and tables for rows such as repositories or dconf keys. Advanced fields are folded away. The form refuses values the server would refuse, and the server checks again on save.
4. **Assign to**: Nobody yet, All devices, or Selected groups and devices, plus **Except** for exclusions.
5. **Save and push**. Assigned devices get the change within seconds.
6. Open a few devices: each restriction shows `applied`, `drifted` (what would change) or `unsupported` (why not). When it looks right, switch to **Enforce (fix drift)** and save again.

The **YAML** tab shows the same profile as a file at any time; edits there go back into the form. **Download YAML** saves it, and **Upload YAML** (on the profile list or in the editor) loads a file, with errors that name the line. The format is exactly what `mdmctl profile apply` reads, so console users and people who keep profiles in Git can work on the same profiles.

## Applying from the command line

```sh
mdmctl profile apply -f examples/workstation-lockdown.yaml
mdmctl profile assign workstation-lockdown --group engineering --exclude-group kiosks
mdmctl profile export workstation-lockdown > workstation-lockdown.yaml
mdmctl profile list
mdmctl profile unassign workstation-lockdown
mdmctl profile delete workstation-lockdown
```

Examples in the repository: [`baseline.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/baseline.yaml), [`workstation-lockdown.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/workstation-lockdown.yaml), [`repositories.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/repositories.yaml), [`custom-settings.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/custom-settings.yaml).

## Validation

Every save goes through the same checks, whichever way it arrives:

1. The YAML must parse and use only known keys (`name`, `enforcement`, `assign_to`, `exclude`, `declarations`, and `identifier`, `domain`, `settings` per declaration).
2. Each domain must exist, and its settings must match the catalog: no unknown settings, the right types, values within limits and patterns, required fields present. Messages name the line and setting, for example `line 14 (security.ssh): max_auth_tries must be between 1 and 10`.
3. The plugin's own rules run next, for things a type can't say: the services domain refuses `ssh`, `mdm-agent` or `NetworkManager`; blocked packages refuse packages the device needs; a dnf repository with signature checks needs a key or `gpgkey_url`; custom settings refuse agent state, `/proc`, `/sys`, `/dev` and `/run`.
4. Scope entries must name groups and devices that exist.
5. **Conflicts**: two profiles that configure the same domain must not reach the same device. The save is refused if they overlap today (two profiles both on `all` with no exclusions always overlap). If smart groups bring two such profiles together later, the device gets the declaration from the profile whose name sorts first and shows the other as `conflict`.

## Versions and delivery

Every declaration has a version. Saving a profile bumps the version only of declarations whose content changed, and versions never go down, even if a profile is deleted and created again. The server publishes the change, every server node rebuilds the bundles of affected connected devices, and devices that are offline get the current bundle when they connect. The agent refuses a bundle that would take any declaration back to an older version.

## Report vs remediate

| | report | remediate |
| --- | --- | --- |
| Checks the device | yes | yes |
| Changes the device | never | when it drifts, every reconcile |
| Device page shows | `applied` or `drifted` with what differs | `applied`, or `drifted`/`failed` if fixing didn't work |
| Removed when the profile leaves | nothing to remove | yes, for domains that can remove |

Report mode is also the safe way to measure a fleet before a change: assign the profile in report mode, read the drift, then switch to remediate.

## When a profile leaves a device

When an enforced profile stops applying to a device (it is unassigned, the device is excluded, it leaves a smart group, or the profile is deleted), the agent takes that domain's settings off again, as Jamf does: drop-in files are deleted and original files come back. The same happens on retire.

Domains that only switch system state stay as they are: the firewall stays on with its rules, installed packages stay installed, removed packages aren't reinstalled, services stay stopped, update settings stay, and the compliance checks never changed anything. Each catalog entry says what happens (the **When the profile leaves the device** line on the [reference](../reference/restrictions.md)). Report-only profiles never changed anything, so nothing is removed for them.

If removal fails (for example a file is locked), the agent logs it and tries again at the next reconcile.

## Reading the results

- **Devices** list: a compliance column and filters for devices that need attention.
- **Device page → Declarations**: each declaration with its profile, domain, version, state and reason, for example `drifted: PasswordAuthentication is yes, want no` or `unsupported: GNOME is not installed`.
- `mdmctl devices show DEVICE_ID` prints the same.
- `compliance.issues` (how many declarations are drifted, failed or in conflict) works in smart groups, for example to scope a policy to non-compliant devices.

## Know-how

- **Start in report mode**, always. Lockout, banners, peripherals and kernel settings can surprise people.
- **One profile per purpose** (baseline, lockdown, repositories, kiosk) keeps conflicts rare and scope readable. Remember: one domain, one profile, per device.
- **Use groups, not device lists**, for scope. A smart group on `os.id` or `ea.department` keeps profiles correct as devices come and go.
- **Read the careful-with list** on [Restrictions catalog](./restrictions.md#careful-with) before enforcing login lockout with root, SD card blocking on Pis, repository replacement, IP forwarding or password expiry.
- **Keep YAML in Git** and apply it from CI if more than one person edits profiles; the audit log records who changed what either way.

## API

| Request | Role | Purpose |
| --- | --- | --- |
| `GET /v1/admin/profiles`, `GET /v1/admin/profiles/{name}` | viewer | List, read |
| `PUT /v1/admin/profiles/{name}` `{enforcement, declarations[]}` | operator | Create or update |
| `PUT /v1/admin/profiles/{name}/assignments` `{targets, exclusions}` | operator | Scope |
| `DELETE /v1/admin/profiles/{name}` | operator | Delete |
| `GET /v1/admin/profiles/{name}/yaml` | viewer | Export |
| `POST /v1/admin/profiles/yaml/parse`, `.../yaml/render` | viewer | Convert between YAML and JSON (the console's YAML tab) |
| `GET /v1/admin/catalog` | viewer | The restriction catalog |
