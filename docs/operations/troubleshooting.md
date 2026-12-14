# Troubleshooting

Start with the logs:

```sh
# server
docker compose -f deploy/docker-compose.yml logs --tail 100 server
docker compose -f deploy/docker-compose.yml logs server | grep 'listening'   # the settings it runs with

# device
sudo systemctl status mdm-agent
sudo journalctl -u mdm-agent -n 100
sudo mdm-agent status
```

## The server

| Symptom | Fix |
| --- | --- |
| Server container stops, log says `permission denied` on `/keys/...` | `sudo chown -R 65532:65532 deploy/keys/server`, then `up -d` again. On setups from before this fix, the data volume also needs it: `docker run --rm -v deploy_serverdata:/data busybox chown 65532:65532 /data`. |
| `load keys from ... (create them with mdmctl keys init)` | `deploy/keys/server` is missing or empty. Restore it from your backup; don't make new keys on a running fleet. |
| All devices offline after a server upgrade, `public_url=https://localhost:8443` in the server log | `MDM_PUBLIC_HOST` wasn't set. Put it in `deploy/.env` and run `up -d` again. `scripts/upgrade-server.sh` checks this before it changes anything. |
| Server stops with `database and data directory don't match` | It came up on a new, empty volume, usually because Compose ran under another project name. Your old data is in the old volumes: list them with `docker volume ls`. Since 0.7.0 the compose file always uses `deploy_pgdata` and `deploy_serverdata`. Use `MDM_ALLOW_EMPTY_STORE=1` only to start over on purpose. |
| `set MDM_PUBLIC_HOST to the IP or DNS name ...` when starting Compose | `deploy/.env` is missing or not in `deploy/`. See [Install the server](../install/server.md#install). |
| `admin token must be at least 16 characters` | Make a longer one: `openssl rand -hex 24`. |
| `docker: unknown shorthand flag: 'f'` | The Compose plugin is missing: `sudo apt install docker-compose-v2` (Ubuntu) or `docker-compose-plugin` (Docker's repository). |
| Image build is killed on a small VM | Out of memory: add swap or use 2 GB. |
| The upgrade script rolled back | It prints the last log lines of the new server. Fix the cause and run it again; your data is untouched and a backup is in `deploy/backups/`. |
| Browser warns about the certificate | Expected: the certificate comes from the server's own CA. Import `ca.crt` (`docker compose -f deploy/docker-compose.yml cp server:/data/ca.crt .`) or accept it once. |

## Enrolling devices

| Symptom | Fix |
| --- | --- |
| `could not reach https://...` | The device can't reach the server. Check the IP, port 8443 and the server's firewall (and the cloud provider's): `curl -k https://IP:8443/healthz` must print `ok`. |
| `server CA fingerprint ... does not match` | The enrollment string is from another server, or something on the network is intercepting HTTPS. Don't continue. Make a new string from the right server. |
| `the server has no .deb for armhf` | 32-bit Raspberry Pi OS. Reinstall with the 64-bit image. |
| `enrollment rejected ... token` | The string was already used or has expired. Make a new one. |
| `already enrolled (state in /var/lib/linux-mdm)` | The device is enrolled. To start over, retire it from the console, then enroll with a new string. |
| `curl is required` / `openssl is required` | `sudo apt install -y curl openssl` (Debian server images lack curl). |
| TLS errors on a Raspberry Pi | The clock is wrong (no battery-backed clock). Wait for `timedatectl` to show `System clock synchronized: yes`. |
| `systemd is not running here` | Containers without systemd: run `mdm-agent run` yourself. Devices need systemd for the service. |

## Devices after enrollment

| Symptom | Fix |
| --- | --- |
| Device shows offline | On the device: `systemctl status mdm-agent` and the journal. `disconnected from server, retrying` with a network error means it can't reach 8443. |
| Agent stopped with "the server revoked this device" | Expected after a revoke. Enroll again with a new string: the old state is moved aside. |
| Agent stopped after retire | Expected. Enroll again with a new string if the device should come back. |
| A restriction shows `unsupported: no plugin for …` | The agent is too old for that domain. Update the agent ([Agent version updates](../devices/agent-updates.md)). |
| `unsupported` on GNOME restrictions | No GNOME on that device (servers, Pis with the Pi desktop). Expected; scope desktop profiles to a smart group of GNOME devices (`desktop.gnome is true`). |
| A restriction stays `drifted` in remediate mode | Read its reason on the device page. Common causes: a package manager lock (apt running elsewhere), a setting the distro overrides, or a domain that can only report (disk encryption). The agent retries every reconcile. |
| `conflict` on a declaration | Two profiles configure the same domain on this device through groups. The first by name wins; narrow one profile's scope. |
| Profile changes reach devices slowly | Changes are pushed at once to online devices. Drift checks run every 5 minutes; set `MDM_RECONCILE_INTERVAL=30s` in `/etc/default/mdm-agent` for faster demos. |
| `rejected bundle from server; keeping last good state` in the agent log | The bundle didn't verify: usually an expired signing key ([rotate it](../security/signing-keys.md#rotate-the-signing-key)) or keys replaced by a new `keys init`. |
| Agent update `failed` with apt output | Fix the cause on the device (a held dpkg lock, a full disk), then **Update agent** on the device page. Failed updates are not retried by themselves. |
| Device marked `reinstall` | The agent is older than 0.9.0: run the install command once more on it. |
| Lost mode doesn't re-lock a desktop | The device needs logind (`loginctl`); notifications need `notify-send`. Check the agent log for `Lost mode`. |

## Console and users

| Symptom | Fix |
| --- | --- |
| "The token was not accepted" | Sign in again with your password or the admin token from `deploy/.env`. Sessions last 12 hours. |
| A user name is locked | Five wrong passwords lock a user name for 15 minutes. |
| Okta users can't sign in | Set a console password and a role for them ([Okta SCIM](../people/okta-scim.md#troubleshooting)). |
| Can't delete a user | They still own devices: reassign or clear those first. |
| Can't delete a group, script or attribute | It is used by a profile, policy or smart group; the error names it. |

## Starting over on a device

Retire it from the console (this removes managed settings and the enrollment), then enroll again with a new string. The new record takes over the old one's history if the machine ID is the same.
