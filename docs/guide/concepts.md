# Concepts and glossary

The words these docs use, in the order you meet them.

**Tenant.** One organisation's world: its devices, profiles, users and keys. A server serves one tenant, set by the keys it starts with. To give each customer their own, run one server per customer with [`mdm-control`](../operations/multi-tenancy.md).

**Enrollment string.** `mdm1:` followed by base64url JSON with the server URL, a single-use token and the fingerprint of the server's CA (SHA-256, plus SHA-384 of the ML-DSA-87 CA). It lets a device trust the server on first contact. Works once, expires after 24 hours by default (up to 30 days). See [Enrollment](../devices/enrollment.md).

**Device.** An enrolled machine, identified by a device ID (`dev_…`) and its own client certificate. A device has a lifecycle state: `prestaged`, `enrolled`, `inactive`, `lost`, `revoked`, `retired` or `replaced` ([Lifecycles](../people/lifecycle.md)).

**Agent.** `mdm-agent`, running as root under systemd on each device. See [The agent](../devices/agent.md).

**Domain.** One area of configuration with its own plugin, such as `security.firewall` or `custom.settings`. There are 17. Each has a catalog entry describing its settings ([reference](../reference/restrictions.md)).

**Declaration.** One domain plus its settings, with an identifier and a version. The version goes up whenever the content changes and never goes back.

**Profile.** A named set of declarations with an enforcement level, assigned to targets. The unit admins work with. See [Profiles](../configuration/profiles.md).

**Enforcement.** `report` only checks and reports drift. `remediate` also fixes it. New profiles are best started in `report`.

**Bundle.** Everything that applies to one device, built by the server and signed: configuration declarations, policies with their scripts, extension attribute scripts.

**Reconcile.** One pass of the agent over its bundle: check each declaration, fix drift where allowed, remove domains that left, report. Every 5 minutes and whenever a bundle arrives.

**Declaration state.** What the agent reports per declaration: `applied` (the device matches), `drifted` (it doesn't, and either the profile is report-only or fixing failed partway), `failed` (the plugin hit an error), `unsupported` (the device can't do it, such as GNOME settings on a headless Pi, with a reason). The console adds `pending` (not reported yet) and `conflict` (another profile configures the same domain on this device).

**Inventory, status items.** Facts a device reports, such as `os.id`, `firewall.active` or `login.last_user`, on change and as a full snapshot daily. See [Inventory](../devices/inventory.md).

**Scope.** Who gets a profile or policy: targets (`all`, a device, `group:NAME`) minus exclusions. An exclusion always wins. See [Groups and scope](../configuration/groups.md).

**Static group / smart group.** A static group holds the devices you list. A smart group holds the devices whose inventory matches criteria rows, recomputed as inventory changes.

**Extension attribute.** Extra inventory: a script every device runs, or a text or pop-up value an admin sets. Shows up as `ea.NAME`.

**Script.** A shell (or any `#!`) script in the library, run as root with Jamf-style arguments `$1` to `$11`.

**Policy.** Work the agent runs on its own when a trigger fires, as often as its frequency allows: scripts, packages, files and processes, inventory updates. See [Policies](../automation/policies.md).

**Command, remote action.** A signed one-off instruction for one device: `lock`, `reenroll`, `retire`, `lost_mode`, `clear_lost_mode`, `update_agent`. States: `pending`, `sent`, `succeeded`, `failed`, `cancelled`.

**Root key, signing key.** The tenant's offline root key certifies an online signing key that signs bundles and commands. Devices pin the root. Both exist in Ed25519 and ML-DSA-87 form. See [Signing keys](../security/signing-keys.md).

**Device CA.** The server's certificate authority that issues device certificates and the server's TLS certificate. There is an ECDSA one and, from 0.15.0, an ML-DSA-87 one.

**Owner token, admin token.** `MDM_ADMIN_TOKEN`: always signs in as admin. Keep it for emergencies and `mdmctl`.

**Roles.** `viewer`, `operator`, `admin` for console users. See [Users and roles](../people/users.md).

**Pre-stage record.** A device-to-be, matched by serial, machine ID or hostname at enrollment, carrying its user, ownership, asset tag and groups.

**Lost mode.** A state in which the agent keeps every session locked and refuses new logins with a message until it is turned off.

**Offboarding rule.** What happens to a deprovisioned user's devices: nothing, flag for review, Lost mode or retire.
