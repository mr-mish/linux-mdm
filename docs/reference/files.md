# Files and paths

Where linux-mdm keeps things, on the server and on devices. Useful for backups, troubleshooting and audits.

## Server host

| Path | What it is |
| --- | --- |
| `deploy/.env` | Your settings: `MDM_PUBLIC_HOST`, `MDM_ADMIN_TOKEN`, optionally `MDM_DB_PASSWORD`. Kept out of Git and reused on every upgrade. See [Configuration](../install/configuration.md). |
| `deploy/keys/root/` | The offline root keys `root.key` (Ed25519) and `root-pq.key` (ML-DSA-87). Not mounted into the container. **Back them up offline.** |
| `deploy/keys/server/` | The online signing keys and certificates, mounted read-only at `/keys`. See [Signing keys](../security/signing-keys.md#files). |
| `deploy/backups/` | Backups `scripts/upgrade-server.sh` makes before every upgrade. See [Upgrade and roll back](../install/upgrade.md). |
| Docker volume `deploy_pgdata` | The Postgres database: devices, profiles, groups, users, audit log, everything else. |
| Docker volume `deploy_serverdata` | The server's data directory, mounted at `/data`. |

### Server data directory (`MDM_DATA_DIR`, `/data` in Docker)

| File | What it is |
| --- | --- |
| `ca.crt`, `ca.key` | The ECDSA device CA (10 years). Issues device certificates and the server's TLS certificate. |
| `pq-ca.crt`, `pq-ca.key` | The ML-DSA-87 device CA, created on first start of 0.15.0. |
| `install-id` | Ties this directory to its database. If one of the two is new and the other is not, the server refuses to start rather than silently replacing the fleet's CA (override with `--allow-empty-store` only when you mean it). |

Losing the data directory means every enrolled device has to re-enroll. Upgrades never touch it.

## Devices

### Agent

| Path | What it is |
| --- | --- |
| `/usr/bin/mdm-agent` | The agent, from the `.deb` or `.rpm` package. |
| `/usr/lib/systemd/system/mdm-agent.service` | Its systemd unit. See [The agent](../devices/agent.md#the-systemd-unit). |
| `/var/lib/linux-mdm/` | The agent's state: enrollment, device key and certificate, the last signed bundle, command and policy history. Every file is listed on [The agent](../devices/agent.md#files). |
| `/var/lib/linux-mdm-settings/` | Originals the agent keeps so it can put things back when a profile leaves: `originals.json` (custom settings), `repositories.json` (package repositories). |
| `journalctl -u mdm-agent` | Its log. |

`/var/lib/linux-mdm`, `/var/lib/linux-mdm-settings` and `/etc/linux-mdm` are off limits to the custom settings domain, so a profile cannot overwrite the agent's own state.

### Files restrictions write

Where possible the agent writes its own drop-in file rather than editing a distribution file, so removing a profile is just deleting the drop-in. The main ones:

| Domain | Files |
| --- | --- |
| `security.ssh` | `/etc/ssh/sshd_config.d/00-linux-mdm.conf` (validated with `sshd -t` before reload) |
| `system.banner` | `/etc/issue`, `/etc/issue.net`, `/etc/motd`, `/etc/ssh/sshd_config.d/01-linux-mdm-banner.conf`, `/etc/dconf/db/gdm.d/01-linux-mdm-banner` |
| `security.kernel` | `/etc/sysctl.d/60-linux-mdm.conf`, `/etc/security/limits.d/60-linux-mdm-core.conf` |
| `devices.peripherals` | `/etc/modprobe.d/linux-mdm-peripherals.conf` |
| `security.lockout` | `/etc/security/faillock.conf` and the distribution's PAM stack |
| `security.passwords` | `/etc/security/pwquality.conf`, `/etc/login.defs` |
| `desktop.screenlock`, `desktop.lockdown` | `/etc/dconf/db/local.d/00-linux-mdm-*` and matching `locks/` files, then `dconf update` |
| `system.updates` | `/etc/apt/apt.conf.d/20auto-upgrades`, `/etc/apt/apt.conf.d/52linux-mdm-unattended-upgrades`, `/etc/dnf/automatic.conf`, timer overrides under `/etc/systemd/system/` |
| `software.repositories` | `/etc/apt/sources.list.d/`, `/etc/apt/keyrings/`, `/etc/yum.repos.d/`, `/etc/pki/rpm-gpg/` |
| `custom.settings` | Any file you name, plus `/etc/dconf/db/local.d/60-linux-mdm-custom` and browser policy files (`/etc/firefox/policies/policies.json`, `/etc/opt/chrome/policies/managed/linux-mdm.json`, `/etc/chromium/policies/managed/linux-mdm.json`) |

The [restriction reference](./restrictions.md) says per domain what it changes and what happens on removal.
