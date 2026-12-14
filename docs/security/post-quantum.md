# Post-quantum and FIPS

linux-mdm uses the **CNSA 2.0 algorithm suite** for device traffic and signing, and every binary runs the **FIPS 140-3 validated Go Cryptographic Module v1.26.0** (CMVP certificate #5581) in FIPS mode. This page explains what is protected with what, how to check it, how to upgrade an existing installation, and where the limits are.

## Algorithms by function

| Function | Algorithm | Since |
| --- | --- | --- |
| Device ↔ server key exchange | TLS 1.3 with **SecP384r1MLKEM1024** (hybrid of P-384 and ML-KEM-1024); agents offer only ML-KEM-1024 groups | 0.12.0 |
| Device certificates | **ML-DSA-87**, from the server's ML-DSA-87 device CA | 0.15.0 |
| Server certificate (to agents) | **ML-DSA-87** chain, chosen by the agent through the ALPN protocol `lmdm-pq/1` | 0.15.0 |
| Profile and command signing | **Ed25519 + ML-DSA-87** hybrid, both required once the ML-DSA-87 root is pinned | 0.14.0 |
| Agent package integrity | **SHA-384** (and SHA-256) from the signed update command | 0.14.0 |
| Enrollment string CA pin | SHA-256 of the ECDSA CA and **SHA-384** of the ML-DSA-87 CA | 0.15.0 |
| Console passwords at rest | PBKDF2-HMAC-**SHA-512**; older SHA-256 hashes are replaced at the next sign-in | 0.15.0 |
| Tenant secrets in `mdm-control` | **AES-256-GCM**; older XChaCha20-Poly1305 records are re-sealed at start | 0.15.0 |
| Browsers and `curl` to the console | TLS 1.3; X25519MLKEM768 and classical groups accepted; ECDSA certificate | 0.12.0 |
| `mdmctl`, `mdm-control` to servers | TLS 1.3, ML-KEM-1024 groups first, X25519MLKEM768 for servers one release behind | 0.12.0 |

## The FIPS module

Every binary is built with `GOFIPS140=v1.26.0` (Makefile, Dockerfile and CI), so it links the frozen, validated Go Cryptographic Module v1.26.0 and starts in FIPS 140-3 mode. That needs Go 1.27.5 or newer. The state shows:

- in the server's start-up log: `crypto="FIPS 140-3 mode on, Go Cryptographic Module v1.26.0 (validated)"`,
- on a device: `mdm-agent status` → `crypto:`,
- per device on its console page.

## Check a device

The device page shows, from its last connection:

- **Connection**: TLS version, cipher and key exchange group, and whether the group is post-quantum.
- **Certificates**: `device ML-DSA-87 · server ML-DSA-87` once the device has moved over.
- **Profile signing**: the pinned ML-DSA-87 root, or Ed25519 only.
- **FIPS**: the agent's mode and module.

On the device:

```sh
sudo mdm-agent status      # pq_root, cert, crypto
```

## Upgrading an existing installation

1. **Upgrade the server** to 0.15.0 or newer ([Upgrade and roll back](../install/upgrade.md)). Agents update themselves.
2. **Add the ML-DSA-87 root** if your keys were made before 0.14.0: `mdmctl keys pq-init`. On a Compose server, run it through the server image, since `mdmctl` is not installed on the host ([exact command](../install/upgrade.md#add-the-post-quantum-ml-dsa-87-root-0-14-0-and-later)). Keys made with `keys init` from 0.14.0 have it already.
3. **Nothing to do for certificates.** On first start a 0.15.0 server creates `pq-ca.crt` and `pq-ca.key` next to `ca.crt` in its data volume. Agents from 0.15.0 make an ML-DSA-87 key and get it certified over their existing mutual-TLS connection the next time they connect (`device.rekeyed` in the audit log); new enrollment strings carry the ML-DSA-87 CA's SHA-384 so new devices start on it.
4. **Check** the device pages: TLS group `SecP384r1MLKEM1024`, certificates ML-DSA-87 both ways, an ML-DSA-87 root pinned, FIPS on.

Back up the data volume (with `pq-ca.key`) like the rest; `scripts/upgrade-server.sh` does.

## Post-quantum certificates

How the move to ML-DSA-87 certificates works, in detail:

- The server keeps both device CAs. Browsers, `curl`, `mdmctl` and older agents keep getting the ECDSA chain on port 8443; agents that trust the ML-DSA-87 CA ask for it with the ALPN protocol `lmdm-pq/1`, and the server answers with its ML-DSA-87 chain. The server never selects the protocol, so older servers simply ignore it.
- The `welcome` message says whether the server has an ML-DSA-87 CA. If so, and the agent hasn't moved yet, it calls `/v1/renew` with an ML-DSA-87 key over its current identity, receives the new certificate and the ML-DSA-87 CA (authenticated by the pinned ECDSA chain), and reconnects. If anything fails it keeps its current key and tries again later.
- Go's `net/http` drops a TLS configuration's ALPN list on WebSocket upgrades, so the agent dials TLS itself to keep offering `lmdm-pq/1`.

## What we claim, and what we don't

Accurate statements:

- "linux-mdm **uses a FIPS 140-3 validated cryptographic module** (Go Cryptographic Module v1.26.0, CMVP #5581), running in FIPS mode."
- "linux-mdm **uses the CNSA 2.0 algorithm suite** (ML-KEM-1024, ML-DSA-87, SHA-384, AES-256) for device traffic and signing."

Not accurate, and not to be said: "FIPS validated product", "FIPS certified", "CNSA 2.0 certified", or NIAP / Common Criteria evaluated. Those need an evaluation of the product, not just its module.

## Known limits

- **TLS bulk cipher.** Go's TLS 1.3 in FIPS mode always negotiates AES-128-GCM and doesn't let it be configured ([golang/go#29349](https://github.com/golang/go/issues/29349)); CNSA 2.0 asks for AES-256. The key exchange and authentication are CNSA 2.0 strength; the record cipher is AES-128.
- **First contact.** Enrollment pins the ML-DSA-87 CA by SHA-384, but the very first TLS connection (the `install.sh` CA download and the enrollment request) is authenticated by the ECDSA chain.
- **HTTPS proxies** drop the ALPN on the device's WebSocket, so a device behind a proxy gets the ECDSA server chain (which it also trusts). Its own certificate is ML-DSA-87 either way.
- **Browsers** don't support ML-DSA certificates yet, so the console uses the ECDSA certificate.
- **Keys are files.** The online signing key and the CA keys are files readable only by the server's user; KMS/HSM support is planned.

## Security page and crypto profile (0.16.0)

- **Console → Security** shows how many devices meet CNSA 2.0, the server's crypto module, device CAs and signing keys, and a per-device table listing what each device lacks.
- **Crypto profile** (`GET`/`PUT /v1/admin/settings/crypto`, admin to change, audited as `settings.crypto`): `compatible` (default) or `cnsa2`. `cnsa2` can only be switched on when the server runs the validated module and has both the ML-DSA-87 device CA and root. Under it a device needs ML-KEM-1024, an ML-DSA-87 device and server certificate, the ML-DSA-87 root pinned and FIPS mode; a device that only lacks its certificate is told to re-key, any other is refused until it meets the profile.

What we claim, every algorithm, how to check and enforce it, and the known gaps (AES-128-GCM TLS record cipher, classical first contact at enrollment, HTTPS proxies, browsers) are on [CNSA 2.0 and FIPS compliance](./compliance.md).
