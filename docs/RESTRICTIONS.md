# Restrictions

Every restriction is a configuration domain. In the console, open **Profiles**, open or create a profile and click **Add a restriction**. In YAML, add a declaration with the domain and its settings (see [`examples/workstation-lockdown.yaml`](../examples/workstation-lockdown.yaml)). Settings you leave out are not managed.

Start a new profile in **report** mode: devices show what would change and change nothing. Switch to **remediate** once the results look right.

| Domain | Title | What it does | Where it works |
|---|---|---|---|
| `security.firewall` | Firewall | Firewall on, deny inbound by default, allowed ports. SSH stays open unless `keep_ssh: false`. | ufw (Ubuntu, Debian, Pi OS), firewalld (Fedora) |
| `security.ssh` | SSH server hardening | Root login, password login, X11 forwarding, attempts per connection. | Devices with OpenSSH server |
| `devices.peripherals` | Peripherals | Blocks the kernel drivers for USB storage, Bluetooth, webcams, FireWire, Thunderbolt, SD card readers, CD/DVD drives. Keyboards and mice keep working. | All. Hardware in use is blocked once unplugged or after a restart. |
| `desktop.screenlock` | Screen lock | Idle delay and lock, locked in GNOME Settings. | GNOME |
| `desktop.lockdown` | GNOME desktop restrictions | USB automount, camera and microphone in apps, printing, user switching, lock screen notifications, location, recent files, Alt+F2. | GNOME |
| `security.passwords` | Password policy | Length, character types, repeats, user name and dictionary checks, root too; expiry, minimum age and warning, optionally for existing users. Installs pam_pwquality and its dictionary if missing. | All |
| `security.lockout` | Login lockout | Locks an account after N failed logins (console, desktop, sudo, SSH passwords) for a time, or until an admin runs `sudo faillock --user NAME --reset`. | All (pam_faillock via pam-auth-update or authselect) |
| `system.banner` | Login banner | A notice on the console login, before SSH login, on the GNOME login screen and after login. The original files come back when the profile is removed. | All; SSH and GNOME parts where present |
| `security.kernel` | Kernel and network hardening | Core dumps, dmesg and kernel pointers, ptrace, ASLR, unprivileged eBPF, link protection, IP forwarding, ICMP redirects, source routing, SYN cookies, martians, broadcast pings, plus any custom sysctl. | All |
| `system.services` | Services | Stop and disable, or mask, named services. Refuses services the device needs to stay reachable (ssh, mdm-agent, NetworkManager, ...). | All with systemd |
| `packages.required` | Required software | Installs packages. | apt, dnf |
| `packages.blocked` | Blocked software | Removes packages and removes them again if reinstalled. Refuses packages the device needs. | apt, dnf |
| `system.updates` | Automatic updates | Daily security updates, optional restart, optional time. | unattended-upgrades, dnf-automatic |
| `compliance.encryption` | Disk encryption check | Reports devices whose root file system (and optionally swap) isn't on LUKS. Can't fix it; those devices stay drifted. | All |
| `security.mac` | SELinux and AppArmor | Requires SELinux enforcing (switches permissive to enforcing) or AppArmor enabled. | Fedora (SELinux), Debian family (AppArmor) |
| `custom.settings` | Custom settings | Anything the other domains don't cover: whole files (with permissions), single `KEY=VALUE` lines in INI-style files (the rest of the file is kept), GNOME dconf keys with optional locks, Firefox policies (`/etc/firefox/policies/policies.json`) and Chrome/Chromium managed policies. The agent records what each file and key was before, and puts it back when an entry or the whole profile is removed. Agent state, `/proc`, `/sys`, `/dev` and `/run` are off limits. | All; GNOME keys where GNOME is installed |
| `user.settings` | User settings | Files in every user's home folder (people with UID 1000 and up and a login shell), owned by the user, and GNOME settings in each user's own dconf database, set through their desktop session when they log in. Without `enforce` a file is only created when missing and a setting is set once, so users can change them; with it they are put back. Files are written without following symbolic or hard links. Removing the profile takes files back out unless the user changed them; GNOME settings stay as the user's own. | All for files; GNOME settings where GNOME is installed |

Each device reports every restriction as `applied`, `drifted`, `failed` or `unsupported`, with a reason. `unsupported` is expected where a device can't do something, for example GNOME restrictions on a headless Pi.

## Agents need 0.5.0

Devices running an older agent report the new restrictions as `unsupported` ("no plugin for ..."). To upgrade a device, run the install command again on it, with the same or any enrollment string from this server. The script installs the newer package, keeps the enrollment and restarts the agent.

## Careful with

- **Login lockout with `include_root`** can lock root out of the console. Keep an SSH key or another way in.
- **Peripherals: SD card readers** must not be blocked on a Raspberry Pi that boots from its SD card.
- **Kernel: disable IP forwarding** breaks Docker and VM hosts.
- **Password expiry for existing users** expires passwords older than the limit right away. Users are asked to change them at the next login.
