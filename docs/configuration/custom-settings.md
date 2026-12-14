# Custom settings

The `custom.settings` domain covers what the other 16 domains don't: whole files, single keys in INI-style files, GNOME dconf keys, and Firefox and Chrome/Chromium enterprise policies. Everything it changes is recorded first, so an entry that leaves the profile, or the whole profile, goes back to what the device had. Full setting list: [reference](../reference/restrictions.md#custom-settings).

```yaml
name: custom-settings
enforcement: remediate
assign_to: all
declarations:
  - domain: custom.settings
    settings:
      keys:
        # Lock the screen instead of suspending when a laptop lid closes.
        - path: /etc/systemd/logind.conf
          section: Login
          key: HandleLidSwitch
          value: lock
      files:
        - path: /etc/profile.d/company.sh
          mode: "0644"
          content: |
            export COMPANY_HELPDESK=https://help.example.com
      dconf:
        - key: /org/gnome/desktop/interface/clock-format
          value: "'24h'"
          lock: true
      firefox_policies: |
        {"DisableTelemetry": true, "Homepage": {"URL": "https://intranet.example.com", "Locked": true}}
      chrome_policies: |
        {"MetricsReportingEnabled": false, "HomepageLocation": "https://intranet.example.com"}
```

## Files

`files` writes whole files, owned by root, with an optional octal `mode` (default `0644`). Up to 50 files of up to 256 KB each.

- A file that existed is recorded before it is replaced (files over 1 MB can't be recorded, so they are refused) and comes back when the entry goes. A file that didn't exist is deleted.
- Off limits: `/proc`, `/sys`, `/dev`, `/run`, the agent's own state (`/var/lib/linux-mdm`, `/var/lib/linux-mdm-settings`, `/etc/linux-mdm`), and the browser policy files (use the browser settings instead).
- Drift: if someone edits the file, it is rewritten at the next reconcile in remediate mode.

Good uses: `/etc/profile.d/*.sh`, `/etc/sudoers.d/*` (careful: test in report mode on one device first), `/etc/apt/preferences.d/*`, `/etc/environment`, `/etc/hosts` entries, systemd drop-ins such as `/etc/systemd/journald.conf.d/size.conf`.

## Keys in config files

`keys` sets one `KEY=VALUE` line in an INI-style file and keeps the rest of the file as it is. Give the section without brackets, or leave it empty for files without sections. Up to 200 keys. The original value of each key is recorded and put back; a key that wasn't there is removed again.

```yaml
      keys:
        - path: /etc/systemd/logind.conf
          section: Login
          key: IdleAction
          value: lock
        - path: /etc/default/apport
          key: enabled
          value: "0"
```

A file can't be both written whole and have keys set.

## GNOME settings (dconf)

`dconf` sets system-wide defaults for any GNOME key, written to `/etc/dconf/db/local.d/60-linux-mdm-custom`; `lock: true` also writes a lock so users can't change it. Values are GVariant text: `true`, `300`, `'text in quotes'`, `['a', 'b']`, `uint32 0`. Up to 200 keys. Devices without GNOME report `unsupported` for this part.

```yaml
      dconf:
        - key: /org/gnome/desktop/background/picture-uri
          value: "'file:///usr/share/backgrounds/company.png'"
          lock: true
        - key: /org/gnome/desktop/session/idle-delay
          value: "uint32 600"
```

For the common GNOME restrictions there are ready-made domains with friendlier forms: `desktop.screenlock` and `desktop.lockdown`. Use those first; a domain may appear only once per device, so don't set the same keys in both.

## Browser policies

- `firefox_policies`: a JSON object of [Firefox enterprise policies](https://mozilla.github.io/policy-templates/), written to `/etc/firefox/policies/policies.json`.
- `chrome_policies`: a JSON object of [Chrome enterprise policies](https://chromeenterprise.google/policies/), written to the managed policy folders of Google Chrome (`/etc/opt/chrome/policies/managed`), Chromium (`/etc/chromium/...`) and Ubuntu's Chromium (`/etc/chromium-browser/...`). All three are written, so a browser installed later picks them up.

Both must be JSON objects; the server checks that on save. Snap-packaged Firefox on Ubuntu reads `/etc/firefox/policies` too.

## Know-how

- **Prefer a dedicated domain** when one exists: it knows how to check, apply and remove its settings safely on every distro. Custom settings are a precise tool, not a policy language.
- **Report mode first.** A report-only custom profile shows exactly which files and keys differ on which devices before you change anything.
- **One custom profile per device.** Since a domain can only come from one profile per device, group your custom files by audience (all devices, engineering, kiosks) and scope accordingly, rather than one profile per file.
- **Per-user files** (in home folders) and per-user GNOME values arrive with the `user.settings` domain in PR #11; see [Self Service](../automation/self-service.md#user-settings).
