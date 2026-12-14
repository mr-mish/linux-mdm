# Architecture

This page follows a setting from the admin to a device and back, then looks at each part on its own.

## The big picture

```text
  Admin                               Server (Docker: mdm-server + Postgres 16)          Devices
  ─────                               ─────────────────────────────────────────          ───────
  Browser ──HTTPS :8443─────────▶  web console  ─┐
  mdmctl  ──HTTPS :8443 (token)──▶ admin API ────┤    ┌───────────────┐
  Okta    ──HTTPS /scim/v2 ───────▶ SCIM 2.0 ────┼───▶│   Postgres    │◀── LISTEN/NOTIFY ──┐
                                                 │    └───────────────┘                    │
                                    gateway  ◀───┘  signs bundles + commands               │
                                       ▲  │                                                │
              mTLS WebSocket /v1/ws    │  │ bundle, command          ┌──────────────────┐  │
              (one per device) ────────┘  └─────────────────────────▶│ mdm-agent (root) │  │
                                          ◀── hello, status, results │  plugins, policies│  │
                                                                     └──────────────────┘  │
  install.sh ──HTTPS /install.sh, /downloads/* (pinned CA) ───────▶  agent packages        │
  other server nodes ──────────────────────────────────────────────────────────────────────┘
```

Everything a device or admin talks to is on **one port, 8443**, served by `mdm-server`. The server keeps its state in Postgres and its device certificate authorities in a data directory. The signing keys it uses are mounted read-only; the root key that certifies them stays offline.

## A change, end to end

1. **The admin saves a profile** in the console or with `mdmctl profile apply`. The server checks every declaration against the [restriction catalog](../reference/restrictions.md) (types, limits, required fields, the plugin's own rules) and checks that no two profiles configure the same domain on the same device. A declaration whose content changed gets a new, higher version.
2. **The server publishes the change** on the Postgres channel with `NOTIFY`. Every server node listening on it, including the one that took the request, rebuilds the bundle for each device connected to it.
3. **The bundle is built and signed.** A bundle is everything that applies to one device: the configuration declarations from its profiles (with each profile's enforcement level), its policies with their scripts resolved, and the extension attribute scripts. It is signed with the tenant's signing key: Ed25519, plus ML-DSA-87 when the tenant has a post-quantum root. A digest of the declaration set means an unchanged bundle isn't sent again.
4. **The agent verifies it.** It checks the signature chain up to the root key it pinned at enrollment, that the bundle is for this device and tenant, and that no declaration goes back to an older version (replay protection). A bundle that fails is rejected and the last good one stays in force.
5. **The agent reconciles.** For each configuration declaration, the plugin for its domain checks the host. In `remediate` mode drift is fixed straight away; in `report` mode it is only reported. Domains that left the bundle are taken off the host again (see [Profiles](../configuration/profiles.md#when-a-profile-leaves-a-device)).
6. **The agent reports.** Each declaration comes back as `applied`, `drifted`, `failed` or `unsupported` with a reason, plus any inventory items that changed. The server stores them, recomputes smart group membership, and the console shows the result within seconds.

The agent re-checks every declaration every 5 minutes (`MDM_RECONCILE_INTERVAL`), so local changes are found and put back even without a new bundle, and keeps doing so while offline.

## The device connection

- **Transport.** The agent dials `wss://SERVER:8443/v1/ws` with its device certificate (mutual TLS 1.3). The server looks the device up by the certificate's common name and refuses it if the device is unknown, revoked, or the certificate has been superseded by a newer one.
- **Handshake.** The agent sends `hello` with the protocol version (1), its OS facts, agent version, the post-quantum root it pinned and the plugins it has. The server answers `welcome` with the device ID, heartbeat interval and whether it has an ML-DSA-87 device CA. Then the server pushes the current bundle and any queued commands.
- **Heartbeat.** The server pings every 30 seconds and records the last check-in. A device is online while its connection is open.
- **Reconnect.** On any error the agent reconnects with exponential backoff and jitter, from 1 second up to 1 minute. After a reconnect the next status report is a full one, so nothing that happened offline is lost.
- **Revocation.** A revoked device gets `403 revoked` and the agent stops for good (exit code 3, which the systemd unit doesn't restart). See [The agent](../devices/agent.md).

Message types on the socket:

| Type | Direction | Payload |
| --- | --- | --- |
| `hello` | agent → server | protocol version, device facts, capabilities |
| `welcome` | server → agent | device ID, heartbeat, server time, `pq_ca` |
| `bundle` | server → agent | signed envelope around the device's bundle |
| `status` | agent → server | declaration states, changed inventory items, policy runs; `full` on the daily snapshot and after reconnecting |
| `command` | server → agent | signed envelope around one remote action |
| `command_result` | agent → server | `succeeded` or `failed` with detail |
| `error` | either | code and message |

## Several server nodes

Every server node can accept devices. Changes fan out through Postgres `LISTEN/NOTIFY` (`PGNotifier`), so a profile saved on node A reaches devices connected to node B with no extra infrastructure. Without a database URL the server uses an in-memory store and an in-process notifier, which is only for tests and quick tries. The fan-out sits behind an interface so it can move to NATS when fleets grow.

## The server's state

| Where | What |
| --- | --- |
| Postgres (volume `deploy_pgdata`) | Tenants, devices and their status and inventory, profiles and declaration versions, assignments, groups, extension attributes, scripts, policies and runs, commands, users, user groups, sessions, SCIM tokens, pre-stage records, invites, settings and the audit log. Migrations run when the server starts. |
| Data directory (volume `deploy_serverdata`, `/data`) | The ECDSA device CA (`ca.crt`, `ca.key`), the ML-DSA-87 device CA (`pq-ca.crt`, `pq-ca.key`) and an install ID that ties the directory to its database. The server's own TLS certificates (ECDSA and ML-DSA-87) are issued from these CAs at every start, for the public host name and `--extra-hosts`, valid for two years. |
| Key directory (`deploy/keys/server`, read-only) | The online signing keys and the root public key and endorsement. Never the root private key. |

The server refuses to start when the database and data directory don't belong together (one new, one used), which catches an upgrade that came up on an empty volume. See [Troubleshooting](../operations/troubleshooting.md).

## The agent's insides

```text
mdm-agent run
 ├─ connection loop      WebSocket, backoff, hello/welcome, re-key to ML-DSA-87
 ├─ engine               verifies bundles, reconciles every 5 min and on change,
 │   ├─ plugins          one per restriction domain: Check / Apply / Remove / StatusItems
 │   ├─ attributes       extension attribute scripts, about once an hour
 │   └─ policies         triggers (check-in timer, startup, login, network, enrollment, custom),
 │                       frequencies, retries, limits, scripts, packages, files
 ├─ commands             lock, re-enroll, retire, Lost mode, update_agent
 ├─ Lost mode loop       re-locks sessions, /etc/nologin, notifications
 └─ control socket       `mdm-agent policy` talks to the running agent
```

Plugins share one small interface: `Check` compares the host with the desired settings without changing anything, `Apply` makes the host match and must be idempotent, `Remove` (optional) takes managed configuration off again, and `StatusItems` reports inventory facts. Each plugin also ships a catalog entry, which the server uses to validate profiles and the console uses to draw forms. Adding a domain means adding one entry to [`internal/plugins/registry`](https://github.com/mr-mish/linux-mdm/blob/main/internal/plugins/registry/registry.go).

## Code layout

| Path | What lives there |
| --- | --- |
| `cmd/mdm-server`, `cmd/mdm-agent`, `cmd/mdmctl`, `cmd/mdm-control` | The four programs |
| `internal/agent` | Enrollment, connection loop, reconcile engine, policies, commands, Lost mode, self-update |
| `internal/server` | HTTP API, WebSocket gateway, push, scope and conflicts, groups, policies, users, SCIM, lifecycles |
| `internal/store` | Postgres and in-memory stores, SQL migrations |
| `internal/plugins/*` | One package per restriction domain, plus `registry` |
| `internal/catalog` | The settings description language and its validator |
| `internal/groups` | Smart group criteria and evaluation |
| `internal/signing`, `internal/keys` | Root and signing keys, bundle envelopes, the on-disk key layout |
| `internal/pki` | Device CAs, certificates and the TLS profile |
| `internal/protocol` | Enrollment API and WebSocket messages |
| `internal/control` | `mdm-control`: tenants, DigitalOcean provider, provisioning |
| `web/` | The console (Vue 3, TypeScript, Vite), embedded into `mdm-server` |
| `deploy/`, `packaging/`, `scripts/` | Compose stack, systemd unit and package specs, builders, upgrade and restore scripts |
| `docs/` | This site |
