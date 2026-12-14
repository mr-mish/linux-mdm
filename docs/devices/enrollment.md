# Enrollment

Enrollment turns a machine into a managed device: it gets a device ID, its own key and certificate, and the tenant's root keys to check everything the server sends later. It takes one command and one single-use enrollment string.

## The short version

1. Console → **Devices → Enroll a device**, give it a label, copy the command. Or `mdmctl token create --label pi-kitchen`.
2. On the device:

   ```sh
   curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'
   ```

3. The device shows up online in the console within seconds.

Per-distro preparation (curl on Debian, 64-bit Raspberry Pi OS, a synchronised clock on Pis) is on [Set up a fleet](../install/fleet.md#what-each-kind-of-device-needs-first).

## The enrollment string

`mdm1:` followed by unpadded base64url JSON:

```jsonc
{
  "url": "https://192.168.1.50:8443",
  "token": "kq3…",
  "ca_sha256": "9f2c…",          // SHA-256 of the server's ECDSA device CA
  "pq_ca_sha384": "41ab…"        // SHA-384 of its ML-DSA-87 device CA (servers from 0.15.0)
}
```

- **Single use.** The server stores only a hash of the token and burns it on the first successful enrollment.
- **Expires** after 24 hours by default; `--ttl-hours` (or `ttl_hours` in the API) allows up to 720 hours (30 days).
- **Carries trust.** The fingerprints let the device recognise the right server on first contact, before it has any certificate of its own. Anyone who has the string can enroll one machine, so treat it like a short-lived password.
- **Labels** are only for you: they show in the audit log (`enrollment_token.created`).

## What install.sh does

The installer is served by the server itself at `/install.sh`. You can read it first (`curl -k https://SERVER:8443/install.sh | less`).

1. Checks it runs as root, that the string starts with `mdm1:`, and that `curl`, `openssl`, `sha256sum` and `base64` exist.
2. Decodes the string and downloads `/ca.crt`. **`-k` is used only for this one download**: the script hashes the CA and stops with `server CA fingerprint ... does not match the enrollment string; not installing` if it isn't the one in the string. Every later download is verified against that CA.
3. Picks the package: with `dpkg`, the `.deb` for `dpkg --print-architecture` (`amd64`, `arm64`); with `rpm`, the `.rpm` for `uname -m` (`x86_64`, `aarch64`). It asks the server for the newest one (`/downloads/latest?format=deb&arch=arm64`), downloads and installs it with `apt-get`, `dpkg`, `dnf` or `rpm`.
4. Enrolls with `mdm-agent enroll`, unless the device is already enrolled (and not revoked), in which case it keeps the enrollment. That is what makes re-running the installer the way to upgrade old agents.
5. Enables and starts `mdm-agent.service`.

## What `mdm-agent enroll` does

1. Creates a new private key on the device: **ML-DSA-87** when the string carries `pq_ca_sha384`, otherwise ECDSA P-256. The key never leaves the device.
2. Sends a certificate request, the token and the device facts (hostname, OS, kernel, arch, agent version, machine ID, serial) to `POST /v1/enroll`, over a TLS connection it trusts only if the server's chain contains a CA with the pinned SHA-256 fingerprint and the leaf verifies for the URL's host name.
3. Checks the answer: the CA it got matches the pinned fingerprint, the ML-DSA-87 CA matches the SHA-384 one, the new certificate verifies for client authentication, and the ML-DSA-87 root (if any) is endorsed by the Ed25519 root.
4. Writes its state to `/var/lib/linux-mdm` (mode 0700): `device.key`, `device.crt`, `ca.crt`, `pq-ca.crt`, and last `enrollment.json` (device and tenant ID, server and gateway URLs, the pinned root keys). The presence of `enrollment.json` marks a complete enrollment.

The server meanwhile creates the device record (`dev_` plus 20 hex characters), issues its certificate (valid one year), records `device.enrolled` in the audit log, and then either:

- **adopts a previous record** of the same machine (same `/etc/machine-id`), which hands over the user, ownership, asset tag, Lost mode and static groups, or
- **claims a pre-stage record** matching by serial, then machine ID, then hostname, which gives the device its user, ownership, asset tag and groups from the start.

See [Device and user lifecycles](../people/lifecycle.md#re-enrollment) and [Assignments and pre-staging](../people/assignments.md).

## After enrollment

On its first connection the agent gets its bundle (profiles, policies, attribute scripts) and any queued commands, and reports a full status. Policies with the `enrollment` trigger run once within a day of enrolling ([Policies](../automation/policies.md#triggers)).

An agent from 0.15.0 enrolled with an older string (no `pq_ca_sha384`) moves to an ML-DSA-87 certificate by itself on its first connection to a server that has the ML-DSA-87 CA ([Post-quantum](../security/post-quantum.md#post-quantum-certificates)).

## Enrolling again

| Situation | What to do |
| --- | --- |
| Agent is too old to self-update | Run the install command again with any string from this server, even a used one. The enrollment is kept. |
| The device was **retired** | The enrollment is gone; run the install command with a **new** string. The new record takes over the old one's history. |
| The device was **revoked** | The agent stopped and marked its state revoked. Run the install command (or `sudo mdm-agent enroll STRING && sudo systemctl restart mdm-agent`) with a new string; the old state is moved aside to `/var/lib/linux-mdm.revoked-<time>`, not deleted. |
| You reinstalled the OS | Enroll with a new string. If `/etc/machine-id` survived, the old record hands over to the new one. |
| A cloned VM | Reset `/etc/machine-id` before enrolling the clone (`sudo rm /etc/machine-id && sudo systemd-machine-id-setup`). Otherwise the server sees two machines with one ID; it leaves a connected record alone and notes the duplicate in the audit log. |
| You want a new key on a healthy device | Use the **Re-enroll** remote action instead; no string needed ([Remote commands](./remote-commands.md)). |

`mdm-agent enroll` refuses to run on an enrolled, non-revoked device (`already enrolled (state in /var/lib/linux-mdm); remove it to re-enroll`). Removing the state by hand works but leaves the old record on the server; prefer retire, then enroll.

## Device certificate lifetime

Device certificates are valid for one year from enrollment or the last re-enroll. The agent does not yet renew them on its own before they expire; run **Re-enroll** on long-lived devices within the year (a policy reminder or a smart group on `device.enrolled_at` helps). Signing keys are a separate matter with their own 90-day rotation ([Signing keys](../security/signing-keys.md)).

## API

- `POST /v1/admin/enrollment-tokens` `{label, ttl_hours}` → `{enrollment, expires_at}` (operator role)
- `POST /v1/enroll` `{token, csr, device}` → `{device_id, tenant_id, certificate, ca, root_public_key, root_endorsement, pq_ca, gateway_url}` (no authentication; the token is the authentication)
- `GET /install.sh`, `GET /ca.crt`, `GET /downloads/{name}`, `GET /downloads/latest?format=deb|rpm&arch=ARCH`
