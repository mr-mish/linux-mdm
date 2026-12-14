# Introduction

linux-mdm is declarative device management for Linux laptops, VMs and Raspberry Pis, in the spirit of Jamf Pro and Apple's Declarative Device Management. An admin describes the state devices should be in. Each device reconciles itself towards that state, keeps doing so while offline, and reports back what it found and what it changed.

## What it does

- **Enrolls devices with one command.** `curl ... /install.sh | sudo sh -s -- 'mdm1:...'` checks the server's identity, installs the native `.deb` or `.rpm` for the distro and CPU, enrolls and starts the agent. See [Enrollment](../devices/enrollment.md).
- **Enforces configuration.** Profiles hold declarations from 17 restriction domains: firewall, SSH, peripherals, GNOME screen lock and desktop restrictions, passwords, login lockout, banners, kernel hardening, services, required and blocked packages, package repositories, automatic updates, disk encryption and SELinux/AppArmor checks, and custom files, INI keys, dconf keys and browser policies. See [Profiles](../configuration/profiles.md).
- **Targets the right devices.** Profiles and policies are scoped to all devices, single devices, static groups and smart groups whose membership follows inventory, with exclusions. See [Groups and scope](../configuration/groups.md).
- **Automates work.** A script library and policies that run on check-in, startup, login, network change, enrollment or a custom event, with Jamf's frequencies, retries and limits. See [Policies](../automation/policies.md).
- **Acts remotely.** Lock, re-enroll, retire, Lost mode and agent updates, signed and delivered over the device's live connection, or queued until it reconnects. See [Remote commands](../devices/remote-commands.md).
- **Knows who has what.** Users and roles for the console, Okta SCIM provisioning, primary users, ownership and asset tags, pre-staging, and an offboarding rule. See [People](../people/users.md).
- **Keeps itself current.** Agents update themselves to the server's version; `scripts/upgrade-server.sh` upgrades the server with a backup and automatic rollback. See [Upgrade](../install/upgrade.md).
- **Uses current cryptography.** TLS 1.3 with ML-KEM-1024, ML-DSA-87 device certificates, hybrid Ed25519 + ML-DSA-87 signing, and the FIPS 140-3 validated Go Cryptographic Module. See [Post-quantum and FIPS](../security/post-quantum.md).

## Supported devices

| Distro | Versions tested in CI | Architectures | Notes |
| --- | --- | --- | --- |
| Ubuntu | 22.04, 24.04 | amd64, arm64 | GNOME settings apply on the default desktop. |
| Debian | 12 | amd64, arm64 | Server installs have no GNOME: desktop domains report `unsupported`. |
| Raspberry Pi OS | Bookworm, 64-bit | arm64 | 32-bit (`armhf`) is not supported. |
| Fedora | 40, 41 | x86_64, aarch64 | firewalld, SELinux and dnf. |

Devices need systemd and outbound HTTPS to the server on port 8443. CI installs the packages in Ubuntu 24.04, Ubuntu 22.04, Debian 12, Fedora 41 and arm64 Debian 12 containers on every change, enrolls them and waits for every declaration to report.

## The three programs

| Program | Runs on | What it does |
| --- | --- | --- |
| `mdm-server` | a server (Docker or a binary) | Enrollment API, admin API, the device WebSocket gateway, the web console at `/`, agent package downloads and Okta SCIM. Stores everything in Postgres. |
| `mdm-agent` | every device, as root under systemd | Enrolls, keeps a connection to the server, enforces profiles, runs policies, scripts and remote commands, reports status and inventory, updates itself. |
| `mdmctl` | an admin workstation or the server | Creates keys and enrollment strings, applies profiles, groups, scripts and policies from YAML, runs remote actions, reads the audit log, drives `mdm-control`. |

A fourth program, `mdm-control`, is optional: it gives each customer their own dedicated server. See [Multi-tenancy](../operations/multi-tenancy.md).

## The promise, and its limit

linux-mdm v1 keeps **honest users** compliant. It sets devices up correctly, puts them back when someone changes a setting, and reports anything it can't fix. A user with `sudo` can still stop the agent or copy its key; linux-mdm reports the drift rather than trying to win that fight. If your threat model includes your own admins, plan for attestation (TPM) later; it is not part of v1.

## What isn't built yet

Deliberately deferred after the December demo: a KMS or HSM for the signing key, Postgres row-level security (every table is already tenant-scoped), on-device activation predicates (assignment is decided on the server), staged rollouts, USB/Snap/Flatpak/browser-extension policies, remote wipe, and console sign-in with Okta (OIDC SSO; SCIM provisioning is in). Self Service is written but waits in PR #11.

## Next

- [Architecture](./architecture.md): how the pieces talk to each other.
- [Quick start](./quick-start.md): run everything locally.
- [Concepts and glossary](./concepts.md): the words these docs use.
