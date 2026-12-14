# Trust model

Who trusts whom, based on what, and what an attacker at each point can and can't do.

## The chain of trust

```text
 Tenant root key (offline: Ed25519 + ML-DSA-87)
   └─ certifies ─▶ signing key (on the server, 90 days) ─ signs ─▶ bundles and commands ─▶ agent checks
                                                                                         against pinned root
 Device CA (server data dir: ECDSA, and ML-DSA-87 from 0.15.0)
   ├─ issues ─▶ device certificates ─────────▶ mutual TLS: the server knows which device it talks to
   └─ issues ─▶ server TLS certificate ──────▶ the agent knows it talks to the right server

 Enrollment string ─ carries ─▶ CA fingerprints + single-use token ─▶ first contact without prior trust
```

Two independent things protect a device:

1. **Who it talks to** (transport). The device and server authenticate each other with certificates from the server's device CA, over TLS 1.3. A device is accepted only while it is enrolled, not revoked, and presents its current certificate.
2. **What it accepts** (content). Every bundle and command is signed by the tenant's signing key, which the offline root certified. The device pinned the root at enrollment. Even someone who controls the server process or the network can't make devices accept configuration the signing key didn't sign, and a stolen signing key expires on its own.

## Identities

| Party | Identity | Proved by |
| --- | --- | --- |
| Device | `dev_…` in its certificate's common name | Private key on the device (ML-DSA-87 or ECDSA P-256), certificate from the device CA, valid one year |
| Server | Its public host name | TLS certificate from the device CA, checked against the CA the device pinned at enrollment |
| Tenant | Tenant ID baked into its keys | The root key that certified the current signing key |
| Admin | Session token, the owner token, or a SCIM token | Password sign-in (PBKDF2-HMAC-SHA-512), `MDM_ADMIN_TOKEN`, or a token made in the console |

## First contact

A new device has nothing to trust yet. The enrollment string bridges that: it carries the SHA-256 fingerprint of the server's ECDSA CA (and the SHA-384 of its ML-DSA-87 CA) and a single-use token. `install.sh` downloads the CA with certificate checks off **only** to compare it with that fingerprint, and refuses to continue on a mismatch; everything after that is verified. The agent's enrollment request uses a TLS configuration that accepts the server only if its chain contains the pinned CA. See [Enrollment](../devices/enrollment.md).

So the enrollment string is the secret to protect: anyone who has an unused, unexpired one can enroll one machine. Keep TTLs short (24 hours is the default), make one per device, and watch `device.enrolled` in the audit log.

## What the server holds

- The **signing keys**, not the root. A compromised server can sign new bundles only until the signing key expires (90 days by default) and you rotate it from the offline root.
- The **device CAs**. A compromised CA can issue certificates for new devices; it can't make existing devices accept unsigned configuration.
- Console sessions, SCIM tokens and enrollment tokens only as hashes, and console passwords as PBKDF2-HMAC-SHA-512 hashes. The owner token is in `deploy/.env` (mode 600) and the server's environment.

## What an attacker can and can't do

| Attacker | Can | Can't |
| --- | --- | --- |
| On the network | See that devices talk to the server | Read or change traffic (TLS 1.3, post-quantum key exchange for devices); impersonate the server to an enrolled device |
| With a used or expired enrollment string | Nothing | Enroll |
| With an unused enrollment string | Enroll one machine of theirs | Read other devices' data, or receive commands for other devices |
| With a device's key (e.g. root on that device) | Act as that device: report false status | Act as another device; get past revoke or re-enroll (old certificates stop working at once) |
| With the server's signing key | Sign bundles until the key expires or is rotated | Survive a rotation; forge the root |
| With the root key | Everything for that tenant | Touch other tenants (each has its own root) |
| A user with sudo on their device | Stop the agent, change settings, copy the key | Hide it: the device goes offline or drifted on the server |

## Replay and ordering

Each declaration has a version that only goes up. The agent remembers the highest version it has seen per declaration and rejects any bundle that would go back, so an old signed bundle can't be replayed to undo a change. Commands carry a unique ID that runs at most once.

## Honest-user compliance

linux-mdm v1 keeps cooperative users compliant and reports drift. It does not try to defeat a user with root on their own device: such a user can always stop the agent. Lost mode, lockout and peripheral blocks keep out people **without** root. Hardware-backed attestation (TPM) is a possible later step.

## Revocation

- **Revoke** (console or `mdmctl devices revoke`): the device certificate is refused from that moment on every server node. The agent stops for good until it enrolls again.
- **Re-enroll** action: the device gets a new key and certificate; the old certificate stops working at once.
- **Retire**: managed configuration comes off, the enrollment is deleted on the device, and the server marks it retired and revoked.
- **Signing key rotation** doesn't revoke anything on devices; they accept the new key because the root certified it.

## Audit

Every enrollment, profile, group, attribute, script and policy change, assignment, remote action and its result, user change, SCIM change, setting change and sign-in failure lands in the audit log with who did it. The console shows it under **Audit log**; `mdmctl audit list` prints it. Entries can't be changed or deleted through the API.

## Related

- [Signing keys](./signing-keys.md): rotation, post-quantum root, where keys live.
- [Post-quantum and FIPS](./post-quantum.md): algorithms, the FIPS module, and what we claim.
