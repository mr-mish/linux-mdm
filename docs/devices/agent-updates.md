# Agent version updates

The server, the agent and its packages share one version number, from the `VERSION` file. Each server image carries the agent packages built from the same commit, and agents bring themselves up to that version. You never copy packages around.

## How it works

From agent 0.9.0 on, agents update from the server:

- When an agent connects, the server compares its version with the agent packages it ships. If the agent is older and **Update agents automatically** is on (the default), the server sends it a signed update command.
- The agent downloads the `.deb` or `.rpm` for its architecture from the server over its device certificate, checks the SHA-256 from the signed command, and installs it with apt, dpkg, dnf or rpm. The install runs in its own systemd unit (`mdm-agent-update`), because the package restarts the agent.
- The new agent reconnects and reports the result. Enrollment, settings and managed configuration stay as they were.

A server restart reconnects every device, so after an upgrade the whole fleet updates within a minute or two. Devices that are off update when they next connect.

A failed update is not retried by itself, so a broken package can't loop. The device page shows the error (for example the apt output); fix the cause and press **Update agent** there.

## In the console

**Devices** shows a Versions card: the server version, the agent version it ships, how many devices run an older agent, an **Update N agents now** button and the **Update agents automatically** switch. Outdated agents have an `update` badge. Each device page has **Update agent** while its agent is older, and lists updates with the other remote actions.

## From the command line

```
mdmctl agents versions              # server and agent version, devices per agent version
mdmctl agents update --all          # update every outdated agent now
mdmctl agents update DEVICE_ID      # one device
mdmctl agents auto-update off       # or on
```

## Agents from before 0.9.0

Agents older than 0.9.0 (including ones that report `dev`) can't update themselves. The console marks them `reinstall`. Run the install command on each of them once more; any enrollment string from the server works, and the device keeps its enrollment:

```
curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'
```

After that, they update from the server.


## What happens on the device, step by step

1. The agent verifies the signed `update_agent` command like any other: signature chain to the pinned root, this device and tenant, not run before.
2. It picks its package the way `install.sh` does: `.deb` and `dpkg --print-architecture` where `dpkg` exists, otherwise `.rpm` and `uname -m`.
3. It downloads `/downloads/NAME` from the server over its device certificate and checks the SHA-256 from the command, and from 0.14.0 the SHA-384 too (CNSA 2.0 asks for SHA-384).
4. It writes `update.json` in its state directory (command, from and to versions, package, start time) and starts a transient systemd unit, `mdm-agent-update`, that runs `apt-get install` (or `dpkg -i`, `dnf install`, `rpm -U`) and then restarts `mdm-agent.service`. The install can't run inside the agent's own unit, because the package restarts that unit.
5. The new agent finds `update.json` when it starts and reports the result. The server also marks the command `succeeded` as soon as the device connects with the new version.
6. If the new version hasn't reported within 20 minutes, or the unit failed, the agent reports `failed` with the end of the install log.

Enrollment, settings and managed configuration are untouched by an update. The server only sends updates to newer versions; on Debian-family devices the install also accepts an older package (`--allow-downgrades`), should one ever be sent.

## Rules the server follows

- An update is queued only if the server has packages, the agent is older (`version.Outdated`), and the agent is 0.9.0 or newer. Older agents and `dev` builds get `manual_update` and the `reinstall` badge.
- One update at a time per device: asking again while one is on its way answers `in_progress`.
- An update queued for a version the server no longer ships (because it was upgraded again in between) is cancelled when it would be sent.
- Automatic updates are queued only when a device connects. Turning **Update agents automatically** off stops new automatic updates; queued ones still run.

## Version gates worth knowing

| Agent version | Brings |
| --- | --- |
| 0.5.0 | The broad restriction catalog (older agents report the new domains as `unsupported`) |
| 0.9.0 | Self-update |
| 0.11.0 | `software.repositories` |
| 0.13.0 | Lost mode, `login.users`, `login.last_user`, `device.serial` |
| 0.14.0 | ML-DSA-87 signature checks, SHA-384 package hashes |
| 0.15.0 | ML-DSA-87 device certificates, post-quantum server chain |
| 0.16.0 | No agent changes (server: Security page and CNSA 2.0 crypto profile) |

## Releasing a new version

1. Bump `VERSION` in the pull request with the changes (for example `0.16.0`).
2. After it is merged, run `scripts/upgrade-server.sh` on the server ([Upgrade and roll back](../install/upgrade.md)).
3. Watch **Devices → Versions**: the outdated count drops to zero within a few minutes.
