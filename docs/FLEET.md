# Setting up the demo fleet

This is the checklist for getting 10+ real devices (laptops, VMs and Raspberry Pis on Ubuntu, Debian, Raspberry Pi OS and Fedora) under management for the demo. Allow about 2 hours, most of it spent waiting for VMs to install.

## 1. The server (once, about 15 minutes)

Pick one always-on machine with Docker and the Compose plugin (`docker compose version` must work). It can be a laptop, a VM, a small Linux box or a cloud VM such as a DigitalOcean droplet. All devices must be able to reach it on **TCP 8443**. On a cloud VM, use its public IP below, allow 8443 in the provider's firewall, and don't leave the root key on it. A 1 GB droplet may run out of memory building the image, so add swap or use 2 GB.

```sh
git clone https://github.com/mr-mish/linux-mdm && cd linux-mdm
make build                                   # needs Go 1.27.5+, for mdmctl
bin/mdmctl keys init --out deploy/keys       # then copy deploy/keys/root somewhere offline
sudo chown -R 65532:65532 deploy/keys/server # the server container runs as uid 65532

# Settings live in deploy/.env (not in git), so upgrades reuse them.
# MDM_PUBLIC_HOST: LAN IP, public IP (cloud VM) or a DNS name all devices resolve.
printf 'MDM_PUBLIC_HOST=192.168.1.50\nMDM_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 24)" > deploy/.env
chmod 600 deploy/.env
cat deploy/.env                              # keep the token: it signs you in to the console
docker compose -f deploy/docker-compose.yml up -d --build
```

The image includes the web console and the agent packages, so nothing else needs to be hosted.

Check it from another machine: open `https://192.168.1.50:8443/` and sign in with the admin token. The browser warns about the certificate because it comes from the server's own CA. Accept it, or import `ca.crt` (`docker compose -f deploy/docker-compose.yml cp server:/data/ca.crt .`).

If the server machine runs a firewall, open the port: `sudo ufw allow 8443/tcp` (Ubuntu) or `sudo firewall-cmd --add-port=8443/tcp --permanent && sudo firewall-cmd --reload` (Fedora).

Without Docker: `make all packages`, then run `bin/mdm-server --public-url https://192.168.1.50:8443 --data-dir ./data --keys-dir deploy/keys/server --downloads-dir dist/packages` (add `--database-url` to keep data across restarts).

## 2. Each device (about 2 minutes each)

In the console, open **Devices**, then **Enroll a device**. Give it a label, for example `pi-kitchen`. Copy the command it shows. Each enrollment string works once and expires after 24 hours, so make one per device.

On the device, in a terminal:

```sh
curl -fsSLk https://192.168.1.50:8443/install.sh | sudo sh -s -- 'mdm1:...'
```

The script checks the server's CA against the fingerprint in the string before downloading anything. It then installs the `mdm-agent` package, enrolls the device and starts the service. The device appears in the console as online within a few seconds.

### What each kind of device needs first

| Device | Before running the command | Notes |
|---|---|---|
| Ubuntu 22.04 / 24.04 laptop or VM | `sudo apt install -y curl` (Desktop images already have it) | Screen lock is managed only on GNOME (the default desktop). |
| Debian 12 VM | `sudo apt install -y curl` | No GNOME on a server install, so screen lock shows `unsupported`. That is expected. |
| Fedora 40/41 laptop or VM | nothing | Firewall uses firewalld. Workstation has GNOME. |
| Raspberry Pi 3/4/5 | **64-bit** Raspberry Pi OS (Bookworm) or Ubuntu for Pi. Check: `dpkg --print-architecture` must print `arm64`. Then `sudo apt install -y curl`. | 32-bit Raspberry Pi OS (`armhf`) is not supported. Pi OS's desktop isn't GNOME, so screen lock is `unsupported`. Make sure the clock is right (`timedatectl` shows `System clock synchronized: yes`) before enrolling, because Pis have no battery-backed clock. |

All devices need outbound HTTPS to the server on 8443 and must run systemd (all of the above do).

### A good 10-device mix

- 2 Ubuntu 24.04 laptops or VMs (GNOME, so screen lock is enforced)
- 1 Ubuntu 22.04 VM
- 2 Debian 12 VMs
- 2 Fedora 41 VMs (or 1 VM and 1 laptop)
- 3 Raspberry Pis on 64-bit Raspberry Pi OS

More devices are fine. Enrolling the same machine twice isn't, so use one enrollment string per device.

## 3. Before the demo

- Apply the baseline in **report** mode first, so you can see what would change without touching anything: `bin/mdmctl profile apply -f examples/baseline.yaml` after changing `enforcement:` to `report`, or use **Profiles → New profile** in the console.
- Check the console: every device online, every declaration `applied`, `drifted` or `unsupported`, and nothing `failed`. Fix or note any failure before demo day.
- The baseline firewall keeps SSH (22/tcp) and 8443/tcp open and denies other inbound traffic. If you reach any VM on another port (RDP, VNC, a web app), add it to `allow:` before switching to `remediate`.
- For the demo, make drift show up faster: on the devices you will tamper with, run `echo MDM_RECONCILE_INTERVAL=30s | sudo tee /etc/default/mdm-agent && sudo systemctl restart mdm-agent`. The default is 5 minutes.

## Upgrading agents

From 0.9.0 on, agents update themselves when the server has a newer version (see [UPGRADE.md](UPGRADE.md)). Agents older than that, marked `reinstall` in the console, need the install command run on them once more: any enrollment string from this server works, even a used one. The script checks the server, installs the newer package, keeps the enrollment and restarts the agent.

## Upgrading the server

From the repository root on the server:

```
git pull                      # once, to get the script
scripts/upgrade-server.sh
```

It checks the settings, backs up the database and the device CA, rebuilds, restarts, and goes back to the previous version if the new one doesn't come up. [UPGRADE.md](UPGRADE.md) has the details and how to restore a backup.

Compose reads `MDM_PUBLIC_HOST` and `MDM_ADMIN_TOKEN` from `deploy/.env`. If you set them with `export` instead, set both again, to the same values as before. `MDM_PUBLIC_HOST` must be the address devices use: the server's certificate is made for it, so with a different one enrolled devices can no longer connect, and new enrollment strings point at the wrong address. The server log line `linux-mdm server listening ... public_url=` shows what it is using.

Your data lives in the Docker volumes `deploy_pgdata` (database) and `deploy_serverdata` (device CA). Upgrading never touches them. Don't run `docker compose down -v`, `docker volume prune` or `docker system prune --volumes`: those delete them. Keep `deploy/keys` too, and never run `mdmctl keys init` again on a running fleet.

The server refuses to start if the database is empty while the data directory has been used before, or the other way round. That usually means it was started on a new volume, and the log says so. Find the old volumes with `docker volume ls`, and don't use `MDM_ALLOW_EMPTY_STORE=1` unless you really want to start over.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Server container stops, log says `permission denied` on `/keys/...` | `sudo chown -R 65532:65532 deploy/keys/server`, then `up -d` again. On setups from before this fix, the data volume also needs it: `docker run --rm -v deploy_serverdata:/data busybox chown 65532:65532 /data`. |
| All devices offline after a server upgrade, `public_url=https://localhost:8443` in the server log | `MDM_PUBLIC_HOST` wasn't set. Put it in `deploy/.env` (see "Upgrading the server") and run `up -d` again. |
| Server stops with `database and data directory don't match` | It came up on a new, empty volume, usually because Compose ran under another project name. Your old data is in the old volumes: list them with `docker volume ls`. Since 0.7.0 the compose file always uses `deploy_pgdata` and `deploy_serverdata`. |
| `docker: unknown shorthand flag: 'f'` | The Compose plugin is missing: `sudo apt install docker-compose-v2` (Ubuntu) or `docker-compose-plugin` (Docker's repository). |
| `could not reach https://...` | The device can't reach the server. Check the IP, port 8443 and the server's firewall: `curl -k https://IP:8443/healthz` must print `ok`. |
| `server CA fingerprint ... does not match` | The enrollment string is from another server, or something on the network is intercepting HTTPS. Don't continue. Make a new string from the right server. |
| `the server has no .deb for armhf` | 32-bit Pi OS. Reinstall with the 64-bit image. |
| `enrollment rejected ... token` | The string was already used or has expired. Make a new one. |
| Device shows offline | `sudo systemctl status mdm-agent` and `sudo journalctl -u mdm-agent -n 50` on the device. |
| Need to start over on a device | Retire it from the console (this removes managed settings and the enrollment), then enroll again with a new string. |
