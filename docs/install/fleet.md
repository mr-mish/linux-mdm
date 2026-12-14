# Set up a fleet

This is the checklist for getting 10+ real devices (laptops, VMs and Raspberry Pis on Ubuntu, Debian, Raspberry Pi OS and Fedora) under management for the demo. Allow about 2 hours, most of it spent waiting for VMs to install.

## 1. The server (once, about 15 minutes)

Install the server as described in [Install the server](./server.md). Check that `https://SERVER:8443/healthz` prints `ok` from the network the devices are on, and sign in to the console.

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

## Keeping the fleet current

Agents from 0.9.0 on update themselves to the server's version; older ones, marked `reinstall` in the console, need the install command run once more (any enrollment string from this server works, even a used one). The server is upgraded with `scripts/upgrade-server.sh`. Both are described in [Upgrade and roll back](./upgrade.md) and [Agent version updates](../devices/agent-updates.md).

## Troubleshooting

The most common problems when enrolling (`could not reach`, `server CA fingerprint ... does not match`, `no .deb for armhf`, `enrollment rejected ... token`, a device that shows offline) and their fixes are on [Troubleshooting](../operations/troubleshooting.md#enrolling-devices).
