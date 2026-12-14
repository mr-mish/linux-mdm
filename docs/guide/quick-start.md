# Quick start (local)

Run the server, enroll a device and push a profile, all on one machine or a small lab. For a real installation on a server, use [Install the server](../install/server.md) instead.

## What you need

- Go 1.27.5 or newer (the build uses the FIPS 140-3 Go Cryptographic Module, `GOFIPS140=v1.26.0`)
- Node 20 or newer, for the console (optional: without it the server still runs and serves a note in place of the console)
- Postgres 16, or Docker to run it (optional: without a database URL the server keeps everything in memory)
- A Linux machine or VM with systemd to enroll

## 1. Build

```sh
git clone https://github.com/mr-mish/linux-mdm && cd linux-mdm
make all        # console + binaries in bin/; `make build` skips the console
```

## 2. Make keys

```sh
bin/mdmctl keys init --out keys
```

This creates a tenant root key pair in `keys/root` (Ed25519 and ML-DSA-87) and an online signing key certified by it in `keys/server`, valid for 90 days. The server only ever needs `keys/server`. Keep `keys/root` offline in a real installation: it is what lets you rotate the signing key later without re-enrolling devices. See [Signing keys](../security/signing-keys.md).

## 3. Start the server

```sh
export MDM_ADMIN_TOKEN=$(openssl rand -hex 24)
bin/mdm-server --public-url https://$(hostname -f):8443 \
  --database-url postgres://mdm:mdm@localhost:5432/mdm \
  --data-dir ./data --keys-dir ./keys/server
```

Leave out `--database-url` to use the in-memory store (everything is lost on restart). The first start creates the device CAs in `./data`. The log line `linux-mdm server listening` shows the public URL, version, tenant, signing key, CA fingerprints and the crypto module state.

## 4. Enroll a device

```sh
export MDM_SERVER=https://$(hostname -f):8443 MDM_CA_FILE=./data/ca.crt
bin/mdmctl token create --label my-laptop
```

On the device, as root:

```sh
mdm-agent enroll 'mdm1:...'
systemctl enable --now mdm-agent      # with the package; or run `mdm-agent run` in a terminal
```

With packages built (`make packages`) and `--downloads-dir dist/packages` on the server, the one-command installer does all of this: `curl -fsSLk https://SERVER:8443/install.sh | sudo sh -s -- 'mdm1:...'`.

## 5. Push a profile and watch it land

```sh
bin/mdmctl profile apply -f examples/baseline.yaml
bin/mdmctl profile assign baseline --all
bin/mdmctl devices list
bin/mdmctl devices show dev_...       # declarations and inventory
```

`examples/baseline.yaml` turns on the firewall (keeping 22 and 8443 open), sets a GNOME screen lock, hardens SSH and installs a few packages. Change `enforcement: remediate` to `report` first if you only want to see what would change.

## 6. Act on the device

```sh
bin/mdmctl devices action dev_... lock --wait     # or reenroll, retire
bin/mdmctl audit list
```

## 7. Open the console

Go to `https://<server>:8443/` and sign in with `MDM_ADMIN_TOKEN`. The browser warns about the certificate because it comes from the server's own CA; accept it or import `data/ca.crt`. Then create an admin user for yourself under **Users** ([Users and roles](../people/users.md)).

## With Docker instead

```sh
make build
bin/mdmctl keys init --out deploy/keys
sudo chown -R 65532:65532 deploy/keys/server
MDM_PUBLIC_HOST=<LAN IP> MDM_ADMIN_TOKEN=$(openssl rand -hex 24) \
  docker compose -f deploy/docker-compose.yml up -d --build
```

The image contains the console and the agent packages, so `install.sh` works straight away. For anything longer-lived than a try-out, put the settings in `deploy/.env` as [Install the server](../install/server.md) describes.

## Run the tests

```sh
make test       # unit and end-to-end tests with the in-memory store
make test-pg    # the same, plus the Postgres store (MDM_TEST_DATABASE_URL)
```

The end-to-end tests run the real server and agent over TLS: a 10-device mixed-distro, mixed-architecture fleet; push, drift and remediation; offline enforcement; conflict rejection; lock, re-enroll and retire (including an action queued while offline); and, with Postgres, two server nodes fanning out a change.
