# Demo script (about 12 minutes)

The story: one admin, a mixed Linux fleet of laptops, VMs and Raspberry Pis on Ubuntu, Debian, Raspberry Pi OS and Fedora. They describe the desired state once, and every device enforces it, reports back and can be acted on remotely.

## Before you start

- The fleet is set up as in [Set up a fleet](../install/fleet.md): 10+ devices online, the `baseline` profile assigned to all in **report** mode.
- One spare device or VM that is **not** enrolled yet, with `curl` installed (for scene 2).
- On two devices you will tamper with (one Ubuntu GNOME laptop, one Fedora VM): `MDM_RECONCILE_INTERVAL=30s` is set as described in [Set up a fleet](../install/fleet.md#_3-before-the-demo).
- All agents on 0.5.0 or later ([Agent version updates](../devices/agent-updates.md)), and a local test account on the Ubuntu laptop for the lockout (`sudo adduser testuser`).
- Browser open on the console and signed in. A terminal open on the Ubuntu laptop and the Fedora VM.

## 1. The fleet at a glance (1 min)

Open **Devices**.

> "These are ten-plus real machines: laptops, VMs and Raspberry Pis, across four distributions and two CPU architectures. Each runs one small agent that holds a live, mutually authenticated connection to the server."

Point out the tiles (managed, online, compliant, need attention) and the OS and arch columns.

## 2. Enroll a device live (2 min)

Click **Enroll a device**, label it `demo-new`, and copy the command. Run it on the spare machine.

> "One command. It checks the server's identity against a fingerprint inside the enrollment string, before it downloads anything. Then it installs the native package for this distro and CPU, enrolls with a single-use token and starts the service."

The device appears online in the list within seconds.

## 3. Declare the desired state (2 min)

Open **Profiles → baseline**. Walk through the four declarations: firewall, GNOME screen lock, SSH hardening and required packages.

> "This is declarative. We don't run scripts on devices; we say what should be true. Every declaration is versioned and signed with a key whose root never touches this server."

Go back to **Devices**. In report mode the fleet shows what *would* change: drifted items, and `unsupported` where a device can't do something (no GNOME on a Pi, for example). Open one device and show the per-declaration detail and inventory.

## 4. Enforce it (2 min)

In **Profiles → baseline**, switch Enforcement to **remediate** and click **Save and push**.

> "The change is pushed to every online device immediately. No polling."

Watch **Devices**: drifted counts drop and devices turn compliant over the next 10–60 seconds (installing packages takes longest).

## 4b. Lock devices down (2 min)

Open **Profiles → New profile**, name it `lockdown`, keep **Report only**, and click **Add a restriction**. Add **Peripherals** (USB storage is already ticked), **Login lockout** and **Login banner**. Each one starts from a recommended setting. Assign it to **All devices** and **Save and push**.

> "Every restriction is a form with plain-language settings. The same profile is a YAML file for people who prefer code."

Click the **YAML** tab to show the same profile as a file, and **Download YAML**. Back on **Devices**, open one: the new restrictions show what would change. Switch the profile to **Enforce** and save. On the Ubuntu laptop, try to log in five times with a wrong password for a test account (not your own) at the console or with `su - testuser`: the account locks. It unlocks after 15 minutes, or right away with `sudo faillock --user testuser --reset`.

## 4c. Target by group (2 min)

1. Attributes → New attribute: `department`, Pop-up menu, choices Engineering and Sales (or `mdmctl attribute apply -f examples/attributes/department.yaml`). Add `examples/attributes/uptime-days.yaml` too, and point out that every device reports `uptime_days` within a check-in.
2. On two device pages, set department to Engineering.
3. Groups → New smart group `engineering-ubuntu`: `ea.department is Engineering` and `os.id is ubuntu`. The preview lists the matching devices as you type.
4. Open a profile, assign it to the group, and exclude a static group `kiosks`. Save.
5. Change one device's department to Sales: it leaves the group within seconds, its page no longer lists the group, and the profile drops off its declarations. In remediate mode the settings it applied come off the device again.

## 4d. Scripts and policies (3 min)

1. `mdmctl script apply -f examples/scripts/set-motd.yaml` and `mdmctl script apply -f examples/scripts/cleanup-tmp.yaml`. Scripts → open `set-motd`: point out the parameter labels ($4 Company name, $5 Support contact) and the OS limit.
2. `mdmctl policy apply -f examples/policies/onboarding.yaml`. On a freshly enrolled device it runs by itself (Enrollment complete trigger); on the others it runs at the next check-in. Open Policies → onboarding → Logs and expand a run: packages, then the motd script with its output.
3. `mdmctl policy apply -f examples/policies/browser-reset.yaml`, then on a device: `sudo mdm-agent policy --event reset-browser -v`. The output prints in the terminal and shows on the device page under Run history.
4. On a device page, Flush onboarding: it runs again at the next check-in. `mdmctl policy flush onboarding` does it for every device.

## 5. Drift and self-healing (2 min)

On the Ubuntu laptop: `sudo ufw disable`. On the Fedora VM: `sudo systemctl stop firewalld`.

> "A user with sudo turns the firewall off. The agent notices on its next check, puts it back, and reports what happened."

Within about 30 seconds both are compliant again; the device page shows the firewall `applied` again. (v1 promise: we keep honest users compliant and report drift; a determined root user can still stop the agent, and the server shows it as offline.)

## 6. Offline devices catch up (1 min, optional)

Unplug a Pi's network. In **Profiles → baseline**, change one setting (for example `max_auth_tries: 3`) and save. Plug the Pi back in.

> "The Pi kept enforcing the last signed state while it was offline. When it reconnects, it gets the new version and reports in."

## 7. Remote actions (2 min)

On the Ubuntu laptop's page:

- **Lock**: the screen locks right away. The action history shows `succeeded`.
- **Re-enroll**: the device gets a fresh key and certificate; the certificate serial changes on the page and the device stays online.

On a VM you can spare, click **Retire**.

> "Retire removes what we manage (screen lock settings, the SSH drop-in), deletes the device's identity and stops the agent. The device moves to 'Removed devices', and nothing it holds can connect again."

## 8. Accountability (30 s)

Open **Audit log**. Every enrollment, profile change, assignment and remote action is there, and entries can't be changed or deleted.

## If something goes wrong

- A device shows offline: check `sudo systemctl status mdm-agent` on it, or skip it. The rest of the fleet keeps working.
- Remediation takes long: package installs on a Pi can take a minute. Move on and come back.
- The console says the token was not accepted: sign in again with the admin token from the server setup.

## Resetting for another run

Switch `baseline` back to **report**. Retired devices need a new enrollment string to come back ([Set up a fleet](../install/fleet.md), step 2).
