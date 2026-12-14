# Restrictions catalog

Every restriction is a configuration domain. In the console, open **Profiles**, open or create a profile and click **Add a restriction**. In YAML, add a declaration with the domain and its settings (see [`examples/workstation-lockdown.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/workstation-lockdown.yaml)). Settings you leave out are not managed.

Every setting of every domain, with types, limits and a recommended starting point, is on the generated [restriction reference](../reference/restrictions.md). How profiles carry restrictions to devices is on [Profiles](./profiles.md).

Start a new profile in **report** mode: devices show what would change and change nothing. Switch to **remediate** once the results look right.

| Domain | Title | What it does | Where it works |
|---|---|---|---|
| [`security.firewall`](../reference/restrictions.md#security-firewall) | Firewall | Firewall on, deny inbound by default, allowed ports. SSH stays open unless `keep_ssh: false`. | ufw (Ubuntu, Debian, Pi OS), firewalld (Fedora) |
| [`security.ssh`](../reference/restrictions.md#security-ssh) | SSH server hardening | Root login, password login, X11 forwarding, attempts per connection. | Devices with OpenSSH server |
| [`devices.peripherals`](../reference/restrictions.md#devices-peripherals) | Peripherals | Blocks the kernel drivers for USB storage, Bluetooth, webcams, FireWire, Thunderbolt, SD card readers, CD/DVD drives. Keyboards and mice keep working. | All. Hardware in use is blocked once unplugged or after a restart. |
| [`desktop.screenlock`](../reference/restrictions.md#desktop-screenlock) | Screen lock | Idle delay and lock, locked in GNOME Settings. | GNOME |
| [`desktop.lockdown`](../reference/restrictions.md#desktop-lockdown) | GNOME desktop restrictions | USB automount, camera and microphone in apps, printing, user switching, lock screen notifications, location, recent files, Alt+F2. | GNOME |
| [`security.passwords`](../reference/restrictions.md#security-passwords) | Password policy | Length, character types, repeats, user name and dictionary checks, root too; expiry, minimum age and warning, optionally for existing users. Installs pam_pwquality and its dictionary if missing. | All |
| [`security.lockout`](../reference/restrictions.md#security-lockout) | Login lockout | Locks an account after N failed logins (console, desktop, sudo, SSH passwords) for a time, or until an admin runs `sudo faillock --user NAME --reset`. | All (pam_faillock via pam-auth-update or authselect) |
| [`system.banner`](../reference/restrictions.md#system-banner) | Login banner | A notice on the console login, before SSH login, on the GNOME login screen and after login. The original files come back when the profile is removed. | All; SSH and GNOME parts where present |
| [`security.kernel`](../reference/restrictions.md#security-kernel) | Kernel and network hardening | Core dumps, dmesg and kernel pointers, ptrace, ASLR, unprivileged eBPF, link protection, IP forwarding, ICMP redirects, source routing, SYN cookies, martians, broadcast pings, plus any custom sysctl. | All |
| [`system.services`](../reference/restrictions.md#system-services) | Services | Stop and disable, or mask, named services. Refuses services the device needs to stay reachable (ssh, mdm-agent, NetworkManager, ...). | All with systemd |
| [`packages.required`](../reference/restrictions.md#packages-required) | Required software | Installs packages. | apt, dnf |
| [`packages.blocked`](../reference/restrictions.md#packages-blocked) | Blocked software | Removes packages and removes them again if reinstalled. Refuses packages the device needs. | apt, dnf |
| [`software.repositories`](../reference/restrictions.md#software-repositories) | Package repositories | Adds APT repositories (deb822 files in `/etc/apt/sources.list.d`, `{codename}` becomes each device's release) and dnf `.repo` files, each with its own signing key. Deleting an entry deletes it from every device. `remove` takes away existing repository files by name (`google-chrome.list`, `docker*`); `replace_existing` leaves only the profile's repositories, emptying `sources.list` and taking every other file away. Everything removed or overwritten is kept and comes back when it leaves the profile or the profile is removed. If `apt-get update` or `dnf makecache` rejects the new list, the previous list is put back and the device reports `failed` with apt's or dnf's error. See [`examples/repositories.yaml`](https://github.com/mr-mish/linux-mdm/blob/main/examples/repositories.yaml). | apt (Ubuntu, Debian, Pi OS), dnf (Fedora, RHEL) |
| [`system.updates`](../reference/restrictions.md#system-updates) | Automatic updates | Daily security updates, optional restart, optional time. | unattended-upgrades, dnf-automatic |
| [`compliance.encryption`](../reference/restrictions.md#compliance-encryption) | Disk encryption check | Reports devices whose root file system (and optionally swap) isn't on LUKS. Can't fix it; those devices stay drifted. | All |
| [`security.mac`](../reference/restrictions.md#security-mac) | SELinux and AppArmor | Requires SELinux enforcing (switches permissive to enforcing) or AppArmor enabled. | Fedora (SELinux), Debian family (AppArmor) |
| [`custom.settings`](../reference/restrictions.md#custom-settings) | Custom settings | Anything the other domains don't cover: whole files (with permissions), single `KEY=VALUE` lines in INI-style files (the rest of the file is kept), GNOME dconf keys with optional locks, Firefox policies (`/etc/firefox/policies/policies.json`) and Chrome/Chromium managed policies. The agent records what each file and key was before, and puts it back when an entry or the whole profile is removed. Agent state, `/proc`, `/sys`, `/dev` and `/run` are off limits. | All; GNOME keys where GNOME is installed |

Each device reports every restriction as `applied`, `drifted`, `failed` or `unsupported`, with a reason. `unsupported` is expected where a device can't do something, for example GNOME restrictions on a headless Pi.

## Agent versions

Agents need 0.5.0 for the catalog, and 0.11.0 for package repositories.
Devices running an older agent report the new restrictions as `unsupported` ("no plugin for ..."). To upgrade a device, run the install command again on it, with the same or any enrollment string from this server. The script installs the newer package, keeps the enrollment and restarts the agent.

## Careful with

- **Login lockout with `include_root`** can lock root out of the console. Keep an SSH key or another way in.
- **Peripherals: SD card readers** must not be blocked on a Raspberry Pi that boots from its SD card.
- **Package repositories with `replace_existing`** leaves devices with only the profile's repositories. Include the distro's own (for Ubuntu, `http://archive.ubuntu.com/ubuntu` with `signed_by: /usr/share/keyrings/ubuntu-archive-keyring.gpg`), or devices stop getting updates. A device whose family has no repositories in the profile is left alone, so an APT-only profile never empties a Fedora device.
- **Kernel: disable IP forwarding** breaks Docker and VM hosts.
- **Password expiry for existing users** expires passwords older than the limit right away. Users are asked to change them at the next login.

## Coming with PR #11

`user.settings` (files in every user's home folder and GNOME values in each user's own dconf database) is written and waits in PR #11 with Self Service. See [Self Service](../automation/self-service.md#user-settings).
