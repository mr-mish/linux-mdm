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

## Add the post-quantum (ML-DSA-87) root, 0.14.0 and later

Servers set up with `mdmctl keys init` from 0.14.0 on have an ML-DSA-87 root from the start. A server set up earlier signs with ed25519 only until you add one. Devices keep working throughout and nothing re-enrolls.

1. Upgrade the server to 0.14.0 or newer (above).
2. Run `mdmctl keys pq-init` where the root key is. If it is still in `deploy/keys/root` on the server, use the mdmctl in the server image:

   ```
   docker compose -f deploy/docker-compose.yml run --rm --no-deps --user 0 \
     -v "$PWD/deploy/keys:/k" --entrypoint mdmctl server \
     keys pq-init --root /k/root/root.key --server-dir /k/server
   sudo chown -R 65532:65532 deploy/keys/server
   docker compose -f deploy/docker-compose.yml restart server
   ```

   If you keep the root key offline, run `mdmctl keys pq-init --root root.key --server-dir server` there (mdmctl 0.14.0 or newer), then copy the five files of `server/` to `deploy/keys/server`, run the `chown` and restart the server.
3. `root-pq.key` now sits next to `root.key`. Keep it with it: `mdmctl keys rotate` uses it and refuses to rotate without it, because devices that pinned the ML-DSA-87 root reject anything signed with ed25519 only.

The server log line `linux-mdm server listening` shows `signing="ed25519 + ML-DSA-87 (root …)"`. Each agent from 0.14.0 pins the new root from the next profile it receives (the root key vouches for it), and from then on requires a valid ML-DSA-87 signature on every profile and command. The console shows this per device under **Profile signing**; `mdm-agent status` shows it as `pq_root`. Agents older than 0.14.0 keep checking ed25519 only until they update.

## Post-quantum certificates, 0.15.0 and later

Nothing to run. On its first start, a 0.15.0 server creates an ML-DSA-87 device CA (`pq-ca.crt` and `pq-ca.key`) next to `ca.crt` in its data volume; the log line `linux-mdm server listening` shows its `pq_ca_sha384`. Back it up with the rest of the volume (`scripts/upgrade-server.sh` does).

- Agents from 0.15.0 move to an ML-DSA-87 device certificate on their own the next time they connect: they make a new ML-DSA-87 key and the server certifies it over the device's existing mutual TLS connection. No re-enrollment, nothing to approve. The audit log records `device.rekeyed`.
- From then on the agent asks for the server's ML-DSA-87 certificate chain and trusts it. Browsers, curl (`install.sh`), mdmctl and older agents keep getting the ECDSA chain from the same port.
- New enrollment strings also carry the ML-DSA-87 CA's SHA-384 fingerprint, so a 0.15.0 agent enrolls straight onto it. Strings made before the upgrade still work; those devices re-key on their first connection.
- The console's device page shows **Certificates** as `device ML-DSA-87 · server ML-DSA-87` once done; `mdm-agent status` shows `cert: ML-DSA-87`.
- Behind an HTTPS proxy the agent can't ask for the ML-DSA-87 server chain on its WebSocket and gets the ECDSA one, which it still trusts. Its own certificate is ML-DSA-87 either way.

The multi-tenant control plane (`mdm-control`) re-seals tenant secrets with AES-256-GCM when it starts. Console passwords move from PBKDF2-HMAC-SHA-256 to PBKDF2-HMAC-SHA-512 the next time each user signs in.

## Enforce CNSA 2.0, 0.16.0 and later

The console has a **Security** page that shows how each device measures up to CNSA 2.0. Once every device you care about shows "meets", an admin can switch the crypto profile to **CNSA 2.0 only** there. Devices that fall short are disconnected and refused until they meet it. Switch back to **Compatible** at any time. Details and limits are in [COMPLIANCE.md](COMPLIANCE.md).
