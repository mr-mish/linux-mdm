# CNSA 2.0 and FIPS compliance

This page describes the cryptography linux-mdm uses, how it lines up with the NSA's **CNSA 2.0** suite and **FIPS 140-3**, and what we can and can't claim. It applies to version 0.15.0 and later with a tenant that has run `mdmctl keys pq-init` (see [Upgrade and roll back](../install/upgrade.md#add-the-post-quantum-ml-dsa-87-root-0-14-0-and-later)).

## What we claim

- linux-mdm **uses a FIPS 140-3 validated cryptographic module**: the Go Cryptographic Module v1.26.0 (CMVP certificate #5581), built in with `GOFIPS140=v1.26.0` and run in FIPS mode. This covers the server, the agent, mdmctl and mdm-control.
- linux-mdm **uses the CNSA 2.0 algorithm suite** for everything between the server and its devices: ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. The one exception is the TLS record cipher; see [Known gaps](#known-gaps).
- An admin can **enforce CNSA 2.0 for devices**. With the `cnsa2` crypto profile, a device that falls short is refused.

What we do **not** claim:

- linux-mdm is not itself a "FIPS 140-3 validated product". A module is validated, not the application that uses it.
- linux-mdm is not "CNSA 2.0 certified" or NIAP evaluated. That needs a Common Criteria evaluation against an NIAP protection profile, which has not been done.

## Algorithms

| Function | Algorithm | Where |
|---|---|---|
| Key exchange, agent to server | SecP384r1MLKEM1024 hybrid (ML-KEM-1024 + ECDH P-384), or pure ML-KEM-1024 | TLS 1.3. Agents offer nothing else (`pki.ClientCurves`). |
| Device authentication | ML-DSA-87 device certificate from the ML-DSA-87 device CA | mTLS client certificate |
| Server authentication to agents | ML-DSA-87 server certificate from the same CA | Sent to agents that ask for it with the ALPN `lmdm-pq/1` |
| Profile and command signing | Ed25519 **and** ML-DSA-87 (hybrid). The agent requires both once it has pinned the ML-DSA-87 root. | Tenant root, then an online signing key, then each envelope |
| Agent package integrity | SHA-384 (alongside SHA-256 for older agents) | Self-update |
| Enrollment pin for the ML-DSA-87 CA | SHA-384 fingerprint in the enrollment string | `pq_ca_sha384` |
| Tenant secrets at rest (mdm-control) | AES-256-GCM, random 96-bit nonce, tenant bound in as associated data | `cipher.NewGCMWithRandomNonce` |
| Console passwords | PBKDF2-HMAC-SHA-512, 210,000 iterations, 128-bit salt | Server user store |
| Key exchange, browsers to console | X25519MLKEM768 where the browser supports it, otherwise classical | TLS 1.3 |
| Console server certificate | ECDSA P-256 | Browsers have no ML-DSA support yet |

The classical ECDSA device CA stays. It authenticates browsers, curl (`install.sh`), mdmctl, agents older than 0.15.0, and the first contact of an enrollment (see below).

## Checking it

- **Console → Security** shows the server's module and keys, the crypto profile, and for every device its key exchange, both certificate algorithms, its profile signing and its FIPS state. A device either "meets" CNSA 2.0 or the page lists what it lacks.
- **Console → device page** shows the same per device under Connection, Crypto module, Profile signing and Certificates.
- On the server, the `linux-mdm server listening` log line shows `crypto="FIPS 140-3 mode on, Go Cryptographic Module v1.26.0 (validated)"`, the signing keys and `pq_ca_sha384`.
- On a device, `mdm-agent status` shows `pq_root`, `cert` and `crypto`.

## Enforcing CNSA 2.0

Console → Security → Crypto profile → **CNSA 2.0 only**. An admin can switch it on only when the server has all three of:

- FIPS mode with a validated module,
- an ML-DSA-87 device CA,
- an ML-DSA-87 tenant root.

Under `cnsa2`, a device connection must have:

1. an ML-KEM-1024 key exchange,
2. an ML-DSA-87 device certificate,
3. an ML-DSA-87 server certificate, as the agent reports it,
4. the ML-DSA-87 root pinned for profiles,
5. the agent running in FIPS 140-3 mode.

A device that has everything except its certificate is told to re-key, and gets in on its next connection. Any other device is refused: it stays enrolled but gets no profiles or commands until it meets the profile or the profile is switched back to `compatible`. Switching profiles is audited as `settings.crypto`.

The profile covers device connections only. Enrollment and the console are outside it; see below.

## Known gaps

- **TLS record cipher is AES-128-GCM.** In FIPS mode, Go's TLS 1.3 always negotiates `TLS_AES_128_GCM_SHA256`, and the cipher suite can't be configured ([golang/go#29349](https://github.com/golang/go/issues/29349)). CNSA 2.0 asks for AES-256. NIST still considers AES-128 secure against known quantum attacks, and the key exchange (ML-KEM-1024) and authentication (ML-DSA-87) are CNSA 2.0. We'll switch once Go allows it.
- **Enrollment first contact is classical.** The agent trusts the server at enrollment through the SHA-256 pin of the ECDSA CA. The ML-DSA-87 CA it receives is then checked against the SHA-384 pin in the same enrollment string. The key exchange of that connection is still ML-KEM-1024, so recorded traffic stays protected. An attacker would need to break ECDSA in real time during the enrollment itself.
- **Behind an HTTPS proxy**, net/http doesn't pass the agent's ALPN through, so the agent gets the ECDSA server chain on its WebSocket. Its own certificate is still ML-DSA-87. Under `cnsa2` such a device is refused (server certificate not ML-DSA-87).
- **Browsers** use the console over X25519MLKEM768 at best, with an ECDSA certificate.
- **The ed25519 half of the hybrid signature stays.** It keeps agents older than 0.14.0 working, and guards against a flaw in the young ML-DSA implementations. A signature needs both halves, so this adds safety and takes none away.
- **Keys are files, not HSM-backed.** The FIPS module runs at Security Level 1. The root keys should be kept offline (`mdmctl keys` supports that).

## Sources

- NSA, *Commercial National Security Algorithm Suite 2.0* (CNSA 2.0), Cybersecurity Advisory.
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 197 (AES), FIPS 180-4 (SHA-2), SP 800-132 (PBKDF2), SP 800-38D (GCM).
- NIST CMVP certificate #5581, Go Cryptographic Module v1.26.0.
- Go documentation, *FIPS 140-3 Compliance* (go.dev/doc/security/fips140).
