# The agent

`mdm-agent` is a single static Go binary that runs as root under systemd on every device. It keeps a connection to the server, enforces the device's signed desired state (also while offline), runs policies, scripts and remote commands, reports status and inventory, and updates itself.

## Install and packages

The `mdm-agent` package (`.deb` for Ubuntu, Debian and Raspberry Pi OS; `.rpm` for Fedora; amd64 and arm64) installs:

- `/usr/bin/mdm-agent`
- the systemd unit `mdm-agent.service`

Upgrading the package restarts an enrolled agent. Removing it keeps the enrollment in `/var/lib/linux-mdm`, so a reinstall picks up where it left off. You normally never install it by hand: [`install.sh`](./enrollment.md#what-install-sh-does) does, and [self-update](./agent-updates.md) keeps it current.

## Commands

```text
mdm-agent [--state-dir DIR] [--interval 5m] [--debug] <command>

  enroll <enrollment-string>  enroll this device with a server
  run                         connect to the server and stay connected (what systemd runs)
  status                      show this device's enrollment
  policy [--event NAME] [-v]  run check-in policies now, or those for a custom event
  version                     print the agent version
```

`mdm-agent status` is the first thing to run when something looks wrong:

```text
device_id:  dev_3f9a1c2b4d5e6f708192
tenant_id:  default
server:     https://192.168.1.50:8443
gateway:    wss://192.168.1.50:8443/v1/ws
root_key:   5c1e0b7d2a9f4e31
pq_root:    a7d03e91c4b25f68 (ML-DSA-87)
cert:       ML-DSA-87
crypto:     FIPS 140-3 mode on, Go Cryptographic Module v1.26.0 (validated)
```

`pq_root` says `none yet` until the server sends an ML-DSA-87 root; `cert` says what the device certificate's key is, and whether it will move to ML-DSA-87.

`mdm-agent policy` talks to the running agent over a root-only socket (`/var/lib/linux-mdm/agent.sock`), like `jamf policy`: it runs the check-in policies that are due now, or with `--event NAME` the policies with that custom event, and prints each one's status (`-v` prints output too). If another policy is running, the request waits its turn.

## The systemd unit

```ini
[Unit]
Description=linux-mdm device agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=/var/lib/linux-mdm/enrollment.json

[Service]
EnvironmentFile=-/etc/default/mdm-agent
ExecStart=/usr/bin/mdm-agent run
Restart=always
RestartPreventExitStatus=3      # revoked: restarting can't help
RestartSec=5
NoNewPrivileges=yes
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
StateDirectory=linux-mdm
StateDirectoryMode=0700
```

The agent changes system configuration, so it runs as root, but the rest of the system is locked down as far as that allows. The unit doesn't start on a machine that isn't enrolled. Exit code 3 means the server revoked the device; the unit stays stopped until the device enrolls again.

## The reconcile loop

The engine holds the last good signed bundle (also on disk, so it survives restarts and works offline) and reconciles:

- every 5 minutes (`MDM_RECONCILE_INTERVAL` in `/etc/default/mdm-agent`, at least `10s`),
- whenever a new bundle arrives,
- when it starts.

One reconcile goes through every configuration declaration:

1. The plugin for the domain **checks** the host. No plugin: `unsupported` ("no plugin for …", typical of an old agent).
2. If it drifted and the profile says `remediate`, the plugin **applies** the settings and checks again. Plugins apply idempotently and leave the host unchanged if they fail; the firewall plugin also checks the server is still reachable afterwards and rolls back if not.
3. The result becomes `applied`, `drifted`, `failed` or `unsupported`, with a reason.
4. Domains this agent applied in remediate mode that are no longer in the bundle are **removed** (see [Profiles](../configuration/profiles.md#when-a-profile-leaves-a-device)). A failed removal is retried next time.
5. Inventory is collected: base facts, each plugin's status items and extension attributes ([Inventory](./inventory.md)).

A status report goes out when declaration states or inventory items changed. A **full** report (everything) goes out after every reconnect and once a day, so the server never misses what happened offline.

## Verifying what the server sends

The agent accepts a bundle or command only if:

- it is signed by a signing key whose certificate the pinned tenant root signed, within its validity window; once an ML-DSA-87 root is pinned, both the Ed25519 and the ML-DSA-87 signatures must verify;
- it is for this device and tenant;
- no declaration in it has a lower version than one already seen (`seen-versions.json`), which stops replays of older bundles;
- for commands, the command ID hasn't run before (`commands.json`). A repeated ID gets the stored result again, in case the first answer was lost.

Anything else is rejected and logged ("rejected bundle from server; keeping last good state"), and the device keeps enforcing what it had.

## Files

Everything lives in `/var/lib/linux-mdm` (mode 0700, root only):

| File | What it is |
| --- | --- |
| `enrollment.json` | Device and tenant ID, server and gateway URLs, the pinned Ed25519 and ML-DSA-87 roots. Its presence means "enrolled". |
| `device.key`, `device.crt` | The device's private key and certificate. |
| `ca.crt`, `pq-ca.crt` | The server's ECDSA and ML-DSA-87 device CAs. |
| `bundle.json` | The last good signed bundle. |
| `seen-versions.json` | The highest version seen per declaration (replay protection). |
| `managed-domains.json` | Domains this agent applied, so it can remove them when they leave. |
| `commands.json` | Results of commands already run. |
| `policy-ledger.json` | Policy run history used for frequencies and retries. |
| `lost.json` | Lost mode message and phone while Lost mode is on. |
| `update.json`, `update/` | An agent update in progress. |
| `last-user` | The last console user seen. |
| `agent.sock` | The control socket for `mdm-agent policy`. |
| `revoked` | Present once the server revoked the device. |

Plugins keep their own backups of files they replaced (for example original banner files or repository files), so they can put them back on removal.

## Logs

```sh
sudo journalctl -u mdm-agent -f          # follow
sudo journalctl -u mdm-agent -n 100      # last 100 lines
```

Useful lines: `connected to server`, `accepted new bundle`, `remediating drift`, `remediation incomplete`, `removed settings: no profile assigns this domain any more`, `running remote action`, `disconnected from server, retrying`. Add `--debug` to `ExecStart` (with a drop-in) for more.

## Offline behaviour

With no connection the agent keeps reconciling against the last good bundle and keeps running policies (their results are queued and sent on reconnect). Commands for an offline device wait on the server and run when it connects. Reconnects back off from 1 second to 1 minute with jitter, so a server restart doesn't get every device at once.

## Retire and revoke, from the device's side

- **Retire**: the agent asks every plugin that can to remove its managed configuration, turns Lost mode off, reports back (listing anything left behind), deletes its enrollment files and stops. It doesn't start again without a new enrollment.
- **Revoke**: the server refuses the certificate (`403 revoked`). The agent writes the `revoked` marker and exits with code 3. Managed configuration stays as it was. A later `enroll` moves the old state aside and starts over.

## Limits by design

The agent keeps honest users compliant. A user with `sudo` can stop it, edit its files or copy its key; the server then shows the device offline or drifted. Lost mode and lockouts keep out people without root, not root.
