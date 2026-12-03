# Upgrading linux-mdm

The server and the agent share one version number, set in the `VERSION` file. A server image carries the agent packages of its own version, and agents update themselves to it.

## Upgrade the server

On the server, from the repository root (for example `~/linux-mdm`):

```
git pull
scripts/upgrade-server.sh
```

The first `git pull` is only needed once, to get the script. After that, `scripts/upgrade-server.sh` does the pull itself. To install a specific version instead of the newest `main`, pass a tag, branch or commit: `scripts/upgrade-server.sh v0.10.0`.

The script:

1. Checks `deploy/.env` has `MDM_PUBLIC_HOST` (not `localhost`) and `MDM_ADMIN_TOKEN`, that `deploy/keys/server` exists and that the checkout has no local changes. It stops before changing anything if one is missing.
2. Backs up the database (`pg_dump`), the data volume with the device CA, `deploy/.env` and the current commit to `deploy/backups/<time>-<version>/`. It keeps the newest 10 (`MDM_KEEP_BACKUPS=20` keeps more). The folder holds the admin token, so it is readable by its owner only and stays out of git.
3. Updates the code and builds the new image while the old server keeps running, then restarts the server. Database changes (migrations) run when the new server starts.
4. Waits up to two minutes for `/healthz`. If the new server doesn't come up, it prints the last log lines, goes back to the previous code and starts that again.

It ends with the old and new version and the backup folder:

```
==> Upgraded 0.9.0 -> 0.10.0
Backup: deploy/backups/20261210-091500-0.9.0
Agents update themselves to 0.10.0 when they reconnect (automatic agent updates are on).
```

Devices drop their connection while the server restarts and reconnect within seconds.

## Agents update themselves

From agent 0.9.0 on, agents update from the server:

- When an agent connects, the server compares its version with the agent packages it ships. If the agent is older and **Update agents automatically** is on (the default), the server sends it a signed update command.
- The agent downloads the `.deb` or `.rpm` for its architecture from the server over its device certificate, checks the SHA-256 from the signed command, and installs it with apt, dpkg, dnf or rpm. The install runs in its own systemd unit (`mdm-agent-update`), because the package restarts the agent.
- The new agent reconnects and reports the result. Enrollment, settings and managed configuration stay as they were.

A server restart reconnects every device, so after an upgrade the whole fleet updates within a minute or two. Devices that are off update when they next connect.

A failed update is not retried by itself, so a broken package can't loop. The device page shows the error (for example the apt output); fix the cause and press **Update agent** there.

### In the console

**Devices** shows a Versions card: the server version, the agent version it ships, how many devices run an older agent, an **Update N agents now** button and the **Update agents automatically** switch. Outdated agents have an `update` badge. Each device page has **Update agent** while its agent is older, and lists updates with the other remote actions.

### From the command line

```
mdmctl agents versions              # server and agent version, devices per agent version
mdmctl agents update --all          # update every outdated agent now
mdmctl agents update DEVICE_ID      # one device
mdmctl agents auto-update off       # or on
```

### Agents from before 0.9.0

Agents older than 0.9.0 (including ones that report `dev`) can't update themselves. The console marks them `reinstall`. Run the install command on each of them once more; any enrollment string from the server works, and the device keeps its enrollment:

```
curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'
```

After that, they update from the server.

## Roll back

If the upgraded server misbehaves, put the backup back:

```
scripts/restore-server.sh deploy/backups/20261210-091500-0.9.0
```

It asks you to type `restore`, stops the server, goes back to the code the backup was made with, restores the database and the data volume, and starts the server. Devices enrolled after the backup was made have to enroll again. Agents that already updated keep their newer version; they work with the older server, which shows them as up to date.

## Releasing a new version

1. Bump `VERSION` (for example `0.10.0`) in the pull request with the changes.
2. After it is merged, run `scripts/upgrade-server.sh` on the server.

The server image builds the agent packages from the same commit, so there is nothing else to copy.
