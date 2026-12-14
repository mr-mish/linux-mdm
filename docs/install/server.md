# Install the server

The supported way to run linux-mdm is the Docker Compose stack in `deploy/`: Postgres 16 and `mdm-server`, on one always-on machine. This takes about 15 minutes. To try things on a laptop first, see the [Quick start](../guide/quick-start.md).

## Choose a machine

- **Anything always-on with Docker and the Compose plugin**: a small Linux box, a VM, or a cloud VM such as a DigitalOcean droplet. `docker compose version` must work.
- **2 GB of memory.** The image is built on the machine, and a 1 GB droplet can run out of memory while building it. Add swap or pick 2 GB.
- **TCP 8443 reachable from every device.** On a cloud VM, allow 8443 in the provider's firewall too.
- **An address devices will always use**: a LAN IP, a public IP, or a DNS name all devices resolve. The server's certificate is made for this address, so changing it later cuts off enrolled devices.

## Install

```sh
git clone https://github.com/mr-mish/linux-mdm && cd linux-mdm
make build                                   # needs Go 1.27.5+, for mdmctl
bin/mdmctl keys init --out deploy/keys       # then copy deploy/keys/root somewhere offline
sudo chown -R 65532:65532 deploy/keys/server # the server container runs as uid 65532

# Settings live in deploy/.env (not in git), so upgrades reuse them.
# MDM_PUBLIC_HOST: LAN IP, public IP (cloud VM) or a DNS name all devices resolve.
printf 'MDM_PUBLIC_HOST=192.168.1.50\nMDM_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 24)" > deploy/.env
chmod 600 deploy/.env
cat deploy/.env                              # keep the token: it signs you in to the console
docker compose -f deploy/docker-compose.yml up -d --build
```

What each step is for:

- **`mdmctl keys init`** makes the tenant's keys: `deploy/keys/root` (the root private keys, Ed25519 and ML-DSA-87) and `deploy/keys/server` (the signing keys the server uses, a certificate for them from the root, and the root public keys). Only `deploy/keys/server` is mounted into the container. Copy `deploy/keys/root` to somewhere offline and delete it from the server once you're comfortable; you need it again only to [rotate the signing key](../security/signing-keys.md#rotate-the-signing-key) (every 90 days by default) or add the post-quantum root.
- **`chown 65532`**: the server image is distroless and runs as the `nonroot` user (uid 65532), which must be able to read its keys.
- **`deploy/.env`**: Compose reads `MDM_PUBLIC_HOST` and `MDM_ADMIN_TOKEN` from it every time, so an upgrade can't come up with different values. `MDM_ADMIN_TOKEN` must be at least 16 characters. Optionally add `MDM_DB_PASSWORD` before the first start to give Postgres a password other than `mdm` (it only takes effect when the database is created).
- **`up -d --build`** builds the image (the console, `mdm-server`, `mdmctl` and the agent `.deb` and `.rpm` packages for amd64 and arm64, all from the same commit) and starts Postgres and the server. Migrations run on start.

## Check it

From another machine:

```sh
curl -k https://192.168.1.50:8443/healthz      # prints ok
```

Open `https://192.168.1.50:8443/` and sign in with the admin token. The browser warns about the certificate because it comes from the server's own CA. Accept it, or import the CA:

```sh
docker compose -f deploy/docker-compose.yml cp server:/data/ca.crt .
```

Read the server's start-up line to confirm the settings:

```sh
docker compose -f deploy/docker-compose.yml logs server | grep 'listening'
```

It shows `public_url=` (must be `https://<MDM_PUBLIC_HOST>:8443`, never `localhost`), `version=`, `tenant=`, `signing_key=` and when it expires, `ca_sha256=` and `pq_ca_sha384=`, `crypto=` (the FIPS module state) and `signing=` (`ed25519 + ML-DSA-87` once the post-quantum root is in).

## Open the firewall on the server

If the server machine runs a host firewall:

```sh
sudo ufw allow 8443/tcp                                                   # Ubuntu, Debian
sudo firewall-cmd --add-port=8443/tcp --permanent && sudo firewall-cmd --reload   # Fedora
```

## First steps in the console

1. **Users → New user**: make yourself an admin with a password, and sign in with that from now on. Keep the admin token for emergencies and `mdmctl` ([Users and roles](../people/users.md)).
2. **Devices → Enroll a device**: make your first enrollment string and run the command it shows on a device ([Set up a fleet](./fleet.md)).
3. **Profiles → New profile**: start from a few restrictions in **report** mode ([Profiles](../configuration/profiles.md)).

## Without Docker

```sh
make all packages          # console, binaries, and agent packages in dist/packages
bin/mdm-server --public-url https://192.168.1.50:8443 \
  --database-url postgres://mdm:PASSWORD@localhost:5432/mdm \
  --data-dir /var/lib/linux-mdm-server --keys-dir /etc/linux-mdm-server/keys \
  --downloads-dir dist/packages
```

`make packages` needs `dpkg-deb` and `rpmbuild` (`apt install rpm` on Debian and Ubuntu). Without `--database-url` the server keeps everything in memory and loses it on restart. Without `--downloads-dir` the server runs but `install.sh` has nothing to install. Run it under systemd with `MDM_ADMIN_TOKEN` in an environment file; every flag has an environment variable ([Server configuration](./configuration.md)).

## Protect your data

Your data lives in two Docker volumes with fixed names, whatever folder or project name Compose runs with:

- `deploy_pgdata`: the database
- `deploy_serverdata`: the device CAs. Without them, enrolled devices can no longer connect.

Upgrading never touches them. Never run `docker compose down -v`, `docker volume prune` or `docker system prune --volumes`, which delete them. Keep `deploy/keys` as well, and never run `mdmctl keys init` again on a running fleet: devices pinned the old root.

`scripts/upgrade-server.sh` backs up both volumes, `deploy/.env` and the commit before every upgrade. See [Upgrade and roll back](./upgrade.md).

## A public certificate for Okta

Devices and browsers use the server's own CA on 8443. Okta's SCIM client needs a publicly trusted certificate, so put a small reverse proxy with a real certificate in front of `/scim/` only. [Okta SCIM](../people/okta-scim.md#a-proxy-for-scim-with-caddy) has a ready Caddy configuration.

## Next

- [Server configuration](./configuration.md): every flag and environment variable.
- [Set up a fleet](./fleet.md): enroll 10+ devices across distros.
- [Upgrade and roll back](./upgrade.md).
