# Signing keys

Each tenant has a two-level key hierarchy, in the spirit of TUF:

- An **offline root key** that never goes on the server. Devices pin its public key at enrollment.
- An **online signing key**, held by the server, with a certificate from the root that says which tenant it signs for and from when to when (90 days by default).

Every bundle and command is signed with the signing key, and devices check the chain up to the pinned root. Rotating the signing key needs the root but no device to re-enroll. Since 0.14.0 both levels are **hybrid**: an Ed25519 key and an ML-DSA-87 (FIPS 204) key side by side, and every envelope carries both signatures.

## Files

`mdmctl keys init --out DIR` creates:

```text
DIR/root/root.key                 offline Ed25519 root private key        ┐ keep offline,
DIR/root/root-pq.key              offline ML-DSA-87 root private key      ┘ together
DIR/server/signing.key            online Ed25519 signing private key      ┐
DIR/server/signing-pq.key         online ML-DSA-87 signing private key    │ the server's
DIR/server/signing.cert.json      root-issued certificate for both        │ --keys-dir
DIR/server/root.pub.json          root public key, handed to devices      │
DIR/server/root-endorsement.json  the Ed25519 root's endorsement of the   │
                                  ML-DSA-87 root, handed to devices       ┘
```

With Docker, `DIR` is `deploy/keys`, and only `deploy/keys/server` is mounted into the container, read-only, owned by uid 65532.

**Back up `DIR/root` somewhere safe and offline** (an encrypted USB stick in a safe, a password manager's secure file storage). Losing it means you can't rotate the signing key, and when the current one expires devices stop accepting new profiles and commands until they re-enroll against a new root.

## Rotate the signing key

Do this before the signing key expires. The server's start-up log shows `signing_key_expires=`.

```sh
# where the root key is (offline machine, or the server if you keep it there)
mdmctl keys rotate --root deploy/keys/root/root.key --server-dir deploy/keys/server
# copy deploy/keys/server to the server if you rotated elsewhere, then:
sudo chown -R 65532:65532 deploy/keys/server
docker compose -f deploy/docker-compose.yml restart server
```

`--valid-days` sets the lifetime (default 90). `keys rotate` uses `root-pq.key` next to `root.key` and refuses to rotate a post-quantum tenant without it, because devices that pinned the ML-DSA-87 root reject anything signed with Ed25519 only. Devices accept the new key with their next bundle, with no re-enrollment.

Without `mdmctl` installed, use the one in the server image:

```sh
docker compose -f deploy/docker-compose.yml run --rm --no-deps --user 0 \
  -v "$PWD/deploy/keys:/k" --entrypoint mdmctl server \
  keys rotate --root /k/root/root.key --server-dir /k/server
```

For tenants made by `mdm-control`: `mdmctl tenants rotate-key SLUG` (the control plane keeps their roots, sealed with its master key).

## Add the post-quantum root to an older tenant

Tenants created before 0.14.0 have an Ed25519 root only. `mdmctl keys pq-init` adds an ML-DSA-87 root: the Ed25519 root endorses it, devices from 0.14.0 pin it from the next bundle they receive, and from then on require both signatures. Nothing re-enrolls. Step by step: [Upgrade and roll back](../install/upgrade.md#add-the-post-quantum-ml-dsa-87-root-0-14-0-and-later).

Check the result:

- Server log: `signing="ed25519 + ML-DSA-87 (root …)"` (before: `ed25519 only; run mdmctl keys pq-init to add ML-DSA-87`).
- Device page: **Profile signing** shows the pinned ML-DSA-87 root.
- On a device: `mdm-agent status` shows `pq_root: <key id> (ML-DSA-87)`.

## What a signature covers

- The **signing certificate** is signed by the Ed25519 root over its classical fields (so older agents verify the same bytes as before) and by the ML-DSA-87 root, with a context string per purpose (`linux-mdm signing-cert v2`), so a signature made for one purpose can't be reused for another.
- Each **envelope** (bundle or command) carries the payload, the signing certificate, an Ed25519 signature and an ML-DSA-87 signature (context `linux-mdm bundle v2`).
- The **root endorsement** names the tenant and the ML-DSA-87 root public key, and is signed by both roots (context `linux-mdm root-endorsement v1`): the Ed25519 signature is what lets devices that enrolled before the post-quantum root existed trust it, and the ML-DSA-87 signature proves the holder of that root agreed.

Agents older than 0.14.0 ignore the ML-DSA-87 parts and keep checking Ed25519, which is why the hybrid can be rolled out without breaking anyone.

## Know-how

- **Put a reminder in your calendar** 2 weeks before `signing_key_expires`. Rotation takes a minute.
- **Never run `keys init` again** on a running fleet: it makes a new root that no device trusts.
- **`--classical-only`** exists for testing; don't use it for real tenants.
- **KMS/HSM** for the online signing key is planned after the demo; today it is a file readable only by the server's user.
