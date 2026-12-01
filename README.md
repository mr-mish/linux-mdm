# linux-mdm

Declarative device management for Linux laptops, VMs and Raspberry Pis, in the spirit of Jamf Pro and Apple's Declarative Device Management. Admins describe desired state; each device reconciles itself and reports back.

Status: **steps 1 and 2 of the demo plan**. Devices enroll, hold a live mTLS WebSocket connection, receive signed profiles the moment an admin changes them, enforce them (also offline), and report per-declaration status and inventory. The web console comes in step 3.

## Components

| Binary | Runs on | What it does |
|---|---|---|
| `mdm-server` | server | Enrollment API, admin API, WebSocket gateway, Postgres store |
| `mdm-agent` | each device (root, systemd) | Enrolls, keeps a connection to the server, reports device facts |
| `mdmctl` | admin workstation | Creates keys and enrollment strings, lists and revokes devices, reads the audit log |

## Trust model

- **Device identity:** each device gets its own client certificate from the server's device CA at enrollment. The gateway accepts only that certificate, and only while the device is not revoked.
- **First contact:** an enrollment string (`mdm1:...`) carries the server URL, a single-use token and the SHA-256 fingerprint of the server CA. The agent refuses to talk to a server whose CA doesn't match.
- **Declaration signing:** each tenant has an offline **root key** and an online **signing key** certified by the root. Devices pin the root public key at enrollment. Signing keys can be rotated with `mdmctl keys rotate` and devices keep working without re-enrolling. The root private key never goes on the server.
- **Replay protection:** versions are monotonic per declaration, so staged rollouts that leave devices on different bundle versions don't break it.
- **v1 promise:** honest-user compliance. A user with sudo can stop the agent or copy its key; v1 reports drift rather than trying to prevent that.

## Quick start (local)

Requires Go 1.24+ and Postgres 16 (or Docker).

```sh
make build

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
bin/mdmctl devices revoke dev_...
bin/mdmctl audit list
```

With Docker: `mdmctl keys init --out deploy/keys`, then
`MDM_PUBLIC_HOST=<LAN IP> MDM_ADMIN_TOKEN=<random> docker compose -f deploy/docker-compose.yml up -d`.

## Profiles and plugins

A profile is a YAML file of configuration declarations plus an enforcement level: `report` only detects drift, `remediate` also fixes it. See [`examples/baseline.yaml`](examples/baseline.yaml).

| Domain | What it manages | Notes |
|---|---|---|
| `security.firewall` | Firewall on, default-deny inbound, allowed ports | ufw on Debian/Ubuntu/Raspberry Pi OS (installed if missing), firewalld on Fedora. Keeps 22/tcp open by default. Rolls back if the server becomes unreachable after a change. |
| `desktop.screenlock` | GNOME idle delay and screen lock, locked so users can't change them | System dconf database. Devices without GNOME report `unsupported`. |
| `security.ssh` | Root login, password auth, X11 forwarding, max auth tries | Drop-in `00-linux-mdm.conf`, validated with `sshd -t` before reload; reverted if invalid. |
| `packages.required` | Packages that must be installed | apt or dnf; per-family extras via `by_family`. |

Each device reports every declaration as `applied`, `drifted`, `failed` or `unsupported` (with a reason), plus inventory items (OS, kernel, arch, firewall, SSH, GNOME) whenever they change and as a full snapshot daily. Two profiles that configure the same domain for the same device are rejected at assignment time.

Changes reach devices immediately: the server publishes over Postgres `LISTEN/NOTIFY`, so it works with several server nodes. Bundles are signed; the agent rejects anything not signed by a key the tenant root certified, and any declaration that goes back to an older version.

## Building for the fleet

`make cross` produces static binaries for `linux/amd64` (laptops, VMs) and `linux/arm64` (Raspberry Pi 3/4/5 on 64-bit Raspberry Pi OS or Ubuntu) in `dist/`.

## Tests

```sh
make test       # unit + end-to-end tests with the in-memory store
make test-pg    # same, plus the Postgres store (set MDM_TEST_DATABASE_URL)
```

The end-to-end tests run the real server and agent over TLS: a 10-device mixed-distro, mixed-architecture fleet; push, drift and remediation; offline enforcement; conflict rejection; and (with Postgres) two server nodes fanning out a change.

## Layout

```
cmd/            mdm-server, mdm-agent, mdmctl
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
deploy/         docker-compose stack
packaging/      systemd unit
```

## Not in the demo yet

Deliberately deferred until after the 31 December demo: KMS/HSM for the signing key, Postgres row-level security (all tables are already tenant-scoped), activation predicates (assignment is server-side for now), agent self-update, staged rollouts, the scale-test harness, and USB/Snap/Flatpak/browser policies. Removing a declaration stops enforcing it but does not undo what it changed.

See the design spec for the full picture.
