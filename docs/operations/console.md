# Console tour

`mdm-server` serves the admin console at `https://SERVER:8443/`. It is a Vue app embedded in the server binary, talking to the same admin API as `mdmctl`. Sign in with a user name and password, or with the admin token. What you can change depends on your [role](../people/users.md#roles); viewers see everything and change nothing.

Pages refresh themselves, so online state, compliance and command results update while you watch.

## Devices

The fleet at a glance.

- **Tiles**: managed devices, online now, compliant, need attention.
- **Versions card**: server version, the agent version it ships, how many devices run older agents, **Update N agents now** and the **Update agents automatically** switch ([Agent version updates](../devices/agent-updates.md)).
- **List**: hostname, OS, arch, agent (with an `update` or `reinstall` badge), status and declaration summary, last seen; filters for states such as inactive, lost and needs review.
- **Enroll a device**: label, **Create enrollment string**, and the ready-to-copy install command.
- **Removed devices**: retired, revoked and replaced records; open one to delete it.

## Device page

Everything about one device:

- Header: hostname, state badges (online, lost, inactive, needs review), and the actions **Lock**, **Lost mode** / **Found**, **Re-enroll**, **Update agent**, **Retire**, **Revoke** ([Remote commands](../devices/remote-commands.md)).
- **Device**: ID, OS, kernel, architecture, agent, enrolled, serial, user (with **Assign** and the suggested user from the last login), ownership and asset tag (**Edit**), groups.
- **Declarations**: every restriction that applies, with its profile, mode, version, state and reason.
- **Policies**: policies in scope with their frequency and last run, **Flush** per policy, and **Run history** with expandable output.
- **Inventory** and **Extension attributes** (set text and pop-up values here).
- **Connection**, **Certificates**, **Profile signing**, **Crypto module**: the device's TLS, certificate algorithms, pinned roots and FIPS state ([Post-quantum](../security/post-quantum.md#check-a-device)).
- **Remote actions**: history with states and details.
- **History**: the device's timeline across re-enrollments.

## Profiles

List with mode, restrictions, scope and last update; **New profile** and **Upload YAML**. The editor has the **Restrictions** form tab and the **YAML** tab, **Add a restriction**, **Enforcement** (Report only / Enforce), **Assign to** and **Except**, **Save and push**, **Download YAML**, **Delete profile**. See [Profiles](../configuration/profiles.md).

## Policies and Scripts

Policies: triggers, frequency, scope, payloads (scripts with their parameter labels, packages, files and processes, maintenance), retry and limits, and the **Logs** tab with every run. Scripts: the library editor with parameter labels, OS limits and time limit. See [Policies](../automation/policies.md) and [Scripts](../automation/scripts.md).

## Groups and Attributes

Groups: static groups with a device picker, smart groups with criteria rows (and/or, brackets, field, operator, value) and a live preview of matching devices. Attributes: script, text and pop-up extension attributes. See [Groups and scope](../configuration/groups.md) and [Extension attributes](../configuration/extension-attributes.md).

## Users

Users, user groups and **Okta SCIM** tokens (admins only). A user's page shows state, role, invite link, **Suspend**, **Activate**, **Deprovision** (with what the offboarding rule will do), **Set password**, their devices and history. See [Users and roles](../people/users.md) and [Okta SCIM](../people/okta-scim.md).

## Lifecycle

Pre-stage records (add, edit, delete), **Import pre-stage CSV** and **Import assignments** with a **Dry run**, and the lifecycle settings: inactive days, offboarding rule, default Lost mode message and phone, keep the user on re-enrollment, assign devices to the user who logs in. See [Lifecycles](../people/lifecycle.md).

## Security

**Fleet** (how many devices meet CNSA 2.0), **Server** (crypto module, device CAs, signing keys), **Crypto profile** (**Compatible** or **CNSA 2.0 only**, admins only, with a confirmation before enforcing), a per-device table of what each device lacks, and **Known limits**. See [CNSA 2.0 and FIPS compliance](../security/compliance.md).

## Audit log

Every change and action with who did it and when. Read-only.

## Your account

Who you are signed in as, your role, and **Change password**. Signed in with the admin token, it explains that the token is set with `MDM_ADMIN_TOKEN` on the server.

## Invites

An invite link opens `/#/invite/<token>`: the person sets a password and is signed in.

## For console developers

```sh
cd web && npm ci && MDM_SERVER=https://localhost:8443 npm run dev
```

The dev server proxies the API to a running `mdm-server`. `make web` builds the console into `web/dist`, which `mdm-server` embeds at build time.
