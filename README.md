# linux-mdm

Declarative device management for Linux laptops, VMs and Raspberry Pis, in the spirit of Jamf Pro and Apple's Declarative Device Management. Admins describe desired state; each device reconciles itself and reports back.

Status: **all four steps of the demo plan**. Devices enroll, hold a live mTLS WebSocket connection, receive signed profiles the moment an admin changes them, enforce them (also offline), and report per-declaration status and inventory. Admins work from a web console or `mdmctl`, and can lock, re-enroll or retire a device remotely. Devices install from native .deb/.rpm packages with one command. Agents update themselves to the server's version, and `scripts/upgrade-server.sh` upgrades the server with a backup first. See [set up a fleet](docs/install/fleet.md), [upgrades](docs/install/upgrade.md), [multi-tenancy](docs/operations/multi-tenancy.md) to give each customer a dedicated server with `mdm-control`, and [the demo script](docs/operations/demo.md).

## Documentation

The full documentation is a site built from [`docs/`](docs/index.md): architecture, install and upgrade, enrollment, the agent, every restriction, groups, scripts and policies, users and SCIM, lifecycles, multi-tenancy, the trust model and post-quantum crypto, troubleshooting, and the API. Preview it with `make docs-serve` (Node 20+) and open http://localhost:5173, or build it with `make docs`. The pages read fine on GitHub too, starting at [docs/index.md](docs/index.md).

## Components

| Binary | Runs on | What it does |
|---|---|---|
| `mdm-server` | server | Enrollment API, admin API, WebSocket gateway, Postgres store, web console at `/` |
| `mdm-agent` | each device (root, systemd) | Enrolls, keeps a connection to the server, enforces profiles, runs remote actions, reports status and inventory |
| `mdmctl` | admin workstation | Creates keys and enrollment strings, manages profiles and devices, runs remote actions, reads the audit log |

## Trust model

- **Device identity:** each device gets its own client certificate from the server's device CA at enrollment. The gateway accepts only that certificate, and only while the device is not revoked.
- **First contact:** an enrollment string (`mdm1:...`) carries the server URL, a single-use token and the SHA-256 fingerprint of the server CA. The agent refuses to talk to a server whose CA doesn't match.
- **Declaration signing:** each tenant has an offline **root key** and an online **signing key** certified by the root. Devices pin the root public key at enrollment. Signing keys can be rotated with `mdmctl keys rotate` and devices keep working without re-enrolling. The root private key never goes on the server.
- **Post-quantum signing:** the hierarchy is hybrid. Next to the ed25519 root and signing key, each tenant has an ML-DSA-87 (FIPS 204) root and signing key; every profile and command carries both signatures. Agents pin the ML-DSA-87 root at enrollment, or from the ed25519 root's endorsement of it on servers that add it later (`mdmctl keys pq-init`, see docs/install/upgrade.md), and from then on require both signatures. Agents older than 0.14.0 ignore the ML-DSA-87 parts.
- **Post-quantum certificates:** next to its ECDSA device CA, the server has an ML-DSA-87 device CA (`pq-ca.crt`, created on first start in the data directory). Agents from 0.15.0 get an ML-DSA-87 device certificate from it, at enrollment (the enrollment string pins it with a SHA-384 fingerprint) or by re-keying on their own over their existing mutual TLS connection, and then authenticate the server by its ML-DSA-87 chain. Browsers, curl, mdmctl and older agents keep getting the ECDSA chain. The console shows both certificate algorithms per device.
- **Secrets and passwords at rest:** the control plane seals tenant secrets with AES-256-GCM (older XChaCha20-Poly1305 records are re-sealed at start), and console passwords are hashed with PBKDF2-HMAC-SHA-512 (older SHA-256 hashes are replaced at the next sign-in).
- **Transport and crypto module:** every connection is TLS 1.3. Agents offer only ML-KEM-1024 key exchanges (SecP384r1MLKEM1024, MLKEM1024), so device traffic is post-quantum; the console also accepts X25519MLKEM768 and classical groups for browsers. Binaries are built with `GOFIPS140=v1.26.0`: they run the FIPS 140-3 validated Go Cryptographic Module v1.26.0 (CMVP certificate #5581) in FIPS mode. Each device's TLS group, cipher and FIPS state show on its console page.
- **CNSA 2.0 and FIPS 140-3:** the console's **Security** page shows every device against CNSA 2.0, and the `cnsa2` crypto profile refuses devices that fall short. What we claim and the known gaps are in [docs/security/compliance.md](docs/security/compliance.md).
- **Replay protection:** versions are monotonic per declaration, so staged rollouts that leave devices on different bundle versions don't break it.
- **v1 promise:** honest-user compliance. A user with sudo can stop the agent or copy its key; v1 reports drift rather than trying to prevent that.

## Quick start (local)

Requires Go 1.27.5+, Node 20+ (for the console) and Postgres 16 (or Docker).

```sh
make all        # console + binaries; `make build` skips the console

# 1. Keys: the root key goes in keys/root (keep it offline), server keys in keys/server.
bin/mdmctl keys init --out keys

# 2. Server (omit --database-url to use an in-memory store).
export MDM_ADMIN_TOKEN=$(openssl rand -hex 24)
bin/mdm-server --public-url https://$(hostname -f):8443 \
  --database-url postgres://mdm:mdm@localhost:5432/mdm \
  --data-dir ./data --keys-dir ./keys/server

# 3. Enrollment string for a device.
export MDM_SERVER=https://$(hostname -f):8443 MDM_CA_FILE=./data/ca.crt
bin/mdmctl token create --label pi-kitchen

# 4. On the device (as root).
mdm-agent enroll 'mdm1:...'
mdm-agent run            # or install packaging/systemd/mdm-agent.service

# 5. Push a profile and watch it land.
bin/mdmctl profile apply -f examples/baseline.yaml
bin/mdmctl profile assign baseline --all
bin/mdmctl devices list
bin/mdmctl devices show dev_...
bin/mdmctl devices action dev_... lock --wait     # or reenroll, retire
bin/mdmctl devices revoke dev_...
bin/mdmctl audit list

# 6. Or open the console: https://<server>:8443/ and sign in with MDM_ADMIN_TOKEN
#    (then add users with roles; see docs/people/users.md).
```

The server certificate comes from the server's own CA (`data/ca.crt`), so a browser warns until you import that CA or accept the warning once.

With Docker: `mdmctl keys init --out deploy/keys`, then
`MDM_PUBLIC_HOST=<LAN IP> MDM_ADMIN_TOKEN=<random> docker compose -f deploy/docker-compose.yml up -d`.

## Profiles and plugins

A profile is a YAML file of configuration declarations plus an enforcement level: `report` only detects drift, `remediate` also fixes it. See [`examples/baseline.yaml`](examples/baseline.yaml).

Seventeen domains cover the network, peripherals, the desktop, accounts and login, system hardening, software and compliance. [`docs/reference/restrictions.md`](docs/reference/restrictions.md) lists every setting (generated from the code), and [`examples/workstation-lockdown.yaml`](examples/workstation-lockdown.yaml) uses most of them. `mdmctl catalog list` prints them from a running server.

Every domain has a catalog entry (labels, help, limits, a recommended starting value) in its plugin package, registered in [`internal/plugins/registry`](internal/plugins/registry/registry.go). The server publishes the catalog at `/v1/admin/catalog`, checks every profile against it when it is saved, and the console builds its forms from it.

Each device reports every declaration as `applied`, `drifted`, `failed` or `unsupported` (with a reason), plus inventory items (OS, kernel, arch, firewall, SSH, GNOME) whenever they change and as a full snapshot daily. Two profiles that configure the same domain for the same device are rejected at assignment time.

When an enforced profile leaves a device (unassigned, excluded, the device leaves a smart group, or the profile is deleted), the agent takes that domain's settings off again, as it does on retire: drop-in files are deleted and original files come back. Domains that only switch system state (firewall, packages, services, updates, compliance) stay as they are; each catalog entry says which. Report-only profiles never changed anything, so nothing is removed for them.

## Groups, scope and extension attributes

A profile is assigned to **targets** and can leave out **exclusions**. Each is `all`, a device (hostname or ID) or `group:NAME`, and an exclusion always wins. In YAML these are `assign_to:` and `exclude:`; on the command line `mdmctl profile assign NAME --group G --exclude-group K --exclude-device HOST`.

- **Static groups** hold the devices you list ([`examples/groups/kiosks.yaml`](examples/groups/kiosks.yaml)).
- **Smart groups** hold the devices whose inventory matches criteria rows: and/or, brackets, a field, an operator (`is`, `like`, `matches regex`, `greater than`, `before`, `more than x days ago`, …) and a value ([`examples/groups/engineering-ubuntu.yaml`](examples/groups/engineering-ubuntu.yaml)). "and" binds tighter than "or". Fields are any inventory item, `device.*`, `os.*`, `compliance.issues` and extension attributes; `mdmctl inventory fields` lists them. Membership is recomputed whenever a device reports, when a group or attribute value changes, and every 5 minutes, and a change pushes new bundles straight away.
- **Extension attributes** add inventory. A `script` attribute runs on every device as root about once an hour (30 s limit) and reports what it prints, or the text inside `<result></result>` ([`examples/attributes/uptime-days.yaml`](examples/attributes/uptime-days.yaml)). `text` and `popup` attributes are set by an admin with `mdmctl attribute set DEVICE NAME VALUE` or on the device page ([`examples/attributes/department.yaml`](examples/attributes/department.yaml)). Values show up as `ea.NAME`.

Two profiles that configure the same domain must not reach the same device. Saving catches overlaps visible today; if a smart group brings two such profiles together later, the device gets the one whose name sorts first and the other shows as `conflict`.

Changes reach devices immediately: the server publishes over Postgres `LISTEN/NOTIFY`, so it works with several server nodes. Bundles are signed; the agent rejects anything not signed by a key the tenant root certified, and any declaration that goes back to an older version.

## Scripts and policies

A **script** lives in the library ([`examples/scripts`](examples/scripts)) with a category, notes, labels for its parameters, a time limit (10 minutes by default, up to 2 hours) and optionally the `os.id` values it runs on. Scripts run as root with the interpreter from their `#!` line (`/bin/sh` without one) and get Jamf-style arguments: `$1` is `/`, `$2` the hostname, `$3` the logged-in user, and `$4` to `$11` the values the policy sets.

A **policy** ([`examples/policies`](examples/policies)) is work the agent runs on its own when a trigger fires, as often as its frequency allows, scoped like a profile (targets, groups, exclusions):

- **Triggers:** `check_in` (a timer, every 15 minutes by default; the server's `--check-in` sets 5m, 15m, 30m or 60m), `startup` (after a boot), `login` (a new logind user session, desktop or SSH), `network` (an address appears or goes away), `enrollment` (once, within a day of enrolling) and `custom` (`sudo mdm-agent policy --event NAME`; plain `mdm-agent policy` runs the check-in policies now, like `jamf policy`).
- **Frequencies:** `once_per_computer` (the default), `once_per_user_per_computer`, `once_per_user` (across all devices), `daily`, `weekly`, `monthly` and `ongoing`. As in Jamf, a failed run counts as a run: a failed once-per-computer policy waits for a flush.
- **Retry:** `retry: {attempts: 1-10, on: check_in | trigger}` tries a failed policy again at the next check-ins, or the next times it is triggered. The run log says which attempt failed and when the agent gives up.
- **Limits:** `limits` restricts a policy to `days` (mon to sun), hours (`start`/`end` in device time; an end before the start spans midnight), `networks` (CIDR) or `wired_only`, and to dates between `active_from` and `active_until`. Outside them a trigger is ignored and the next trigger inside them runs the policy.
- **Payloads**, run in this order: scripts marked `before`, packages to install or remove (with per-family names for Debian and Fedora), files and processes (kill by exact name, delete paths, run a command), scripts marked `after`, then maintenance (update inventory and extension attributes). Scripts marked `reboot` wait for the device's next startup and are reported as a separate startup run.

Every run reports its status and output (up to 64 KB). `mdmctl policy runs NAME [--device DEVICE]` and the console's policy and device pages show them. `mdmctl policy flush NAME [--device DEVICE]` clears the history so a policy that ran once runs again. A script or group a policy uses can't be deleted, and changing a script reaches devices with its policies straight away.

## Console

`mdm-server` serves the admin console at `/`. It shows the fleet with live online state and per-device compliance, each device's declarations, inventory and action history, lets you build profiles from the restriction catalog with forms, or edit, upload and download them as YAML (the same format `mdmctl profile apply` reads), assign them to groups and devices with exclusions (changes push within seconds), build static and smart groups with a live preview of matching devices, define extension attributes and set their values per device, keep a script library, build policies with triggers, frequency, scope and payloads and read their run logs on the policy and device pages, enroll new devices, manage users and read the audit log.

## Users and Okta SCIM

Console users sign in with a user name and password and get a role: viewer (read-only), operator (devices, profiles, policies, actions) or admin (also users, SCIM and settings), directly or through a user group. The admin token stays as the owner login. Okta (or any SCIM 2.0 client) can provision users and groups at `/scim/v2`; map an Okta group to a role once and its members get it. Devices can be assigned to a user, and smart groups can use the owner's fields (`user.department`, `user.groups`, ...). See [users and roles](docs/people/users.md) and [Okta SCIM](docs/people/okta-scim.md).

Devices and users have full lifecycles: pre-staging by serial, machine ID or hostname (one at a time or CSV), inactive and Lost mode states, re-enrollment that keeps a machine's history, deletion, user invites, suspension and deprovisioning (also from Okta), bulk assignment by CSV, and an offboarding rule for a departed user's devices. See [lifecycles](docs/people/lifecycle.md) and [assignments](docs/people/assignments.md).

For console development: `cd web && npm ci && MDM_SERVER=https://localhost:8443 npm run dev` proxies the API to a running server.

## Remote actions

| Action | On the device | Notes |
|---|---|---|
| `lock` | `loginctl lock-sessions` | Fails cleanly where there is no logind (some containers). |
| `reenroll` | New key and certificate via `POST /v1/renew` over the current mTLS identity, then reconnect | The old certificate stops working at once. |
| `retire` | Removes the screen lock dconf files and SSH drop-in, reports back, deletes its enrollment and stops | Firewall and package changes stay. The server marks the device retired and revoked; the systemd unit doesn't start again without an enrollment. |

Actions are signed by the tenant signing key like profiles, checked against the device ID, and run at most once per command ID. An action for an offline device waits and runs when it next connects. Remote wipe is out of scope for v1.

## Building for the fleet

`make cross` produces static binaries for `linux/amd64` (laptops, VMs) and `linux/arm64` (Raspberry Pi 3/4/5 on 64-bit Raspberry Pi OS or Ubuntu) in `dist/`.

`make packages` turns the agent into `mdm-agent` packages in `dist/packages`: `.deb` for Ubuntu, Debian and Raspberry Pi OS and `.rpm` for Fedora, each for amd64 and arm64. It needs `dpkg-deb` and `rpmbuild` (`apt install rpm` on Debian/Ubuntu). The version comes from the `VERSION` file. The packages install the binary and the systemd unit, restart an enrolled agent on upgrade, and keep the enrollment on removal.

Start `mdm-server` with `--downloads-dir dist/packages` (the Docker image does this by itself) and devices install with one command, which the console's **Enroll a device** dialog shows ready to copy:

```sh
curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'
```

`install.sh` fetches the server CA and checks it against the fingerprint in the enrollment string before downloading anything else. It then picks the right package for the distro and CPU, installs it, enrolls and starts the service.

The agent re-checks for drift every 5 minutes. Set `MDM_RECONCILE_INTERVAL=30s` in `/etc/default/mdm-agent` for a livelier demo.

## Tests

```sh
make test       # unit + end-to-end tests with the in-memory store
make test-pg    # same, plus the Postgres store (set MDM_TEST_DATABASE_URL)
```

The end-to-end tests run the real server and agent over TLS: a 10-device mixed-distro, mixed-architecture fleet; push, drift and remediation; offline enforcement; conflict rejection; lock, re-enroll and retire (including an action queued while offline); and (with Postgres) two server nodes fanning out a change.

CI also builds the packages and runs `scripts/ci-install-test.sh`. That script installs them with `install.sh` in Ubuntu 24.04, Ubuntu 22.04, Debian 12, Fedora 41 and arm64 Debian 12 containers (the last stands in for a Raspberry Pi). It then waits until every device is online and has reported every declaration.

## Layout

```
cmd/            mdm-server, mdm-agent, mdmctl, mdm-control (per-customer servers)
internal/
  agent/        enrollment, connection loop, reconcile engine
  declaration/  declaration model, server tokens, per-declaration version checks
  signing/      root/signing key hierarchy and bundle envelopes
  plugin/       payload plugin interface
  plugins/      firewall, screenlock, sshd, packages
  sys/          host abstraction (commands, files) with a fake for tests
  keys/         on-disk key layout used by mdmctl and the server
  pki/          device CA and mTLS certificates
  protocol/     enrollment API and WebSocket messages
  server/       HTTP API and WebSocket gateway
  store/        Postgres and in-memory stores, SQL migrations
  osinfo/       OS facts (os-release, kernel, arch)
  docgen/       generates docs/reference/restrictions.md from the catalog
web/            admin console (Vue 3 + TypeScript + Vite), embedded in mdm-server
deploy/         docker-compose stack
packaging/      systemd unit, deb maintainer scripts, rpm spec
scripts/        package builders and the CI install test
docs/           documentation site (VitePress)
docs/           fleet setup guide and demo script
```

## Not in the demo yet

Deliberately deferred until after the 31 December demo: KMS/HSM for the signing key, Postgres row-level security (all tables are already tenant-scoped), activation predicates (assignment is server-side for now), agent self-update, staged rollouts, the scale-test harness, USB/Snap/Flatpak/browser policies, and console sign-in with Okta (OIDC SSO; SCIM provisioning is in).

See the design spec for the full picture.
