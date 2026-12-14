# Dedicated servers per customer (mdm-control)

`mdm-control` gives each customer their own Linux MDM server, which is the stack from `deploy/docker-compose.yml` on its own DigitalOcean droplet. Customers share nothing: each one gets its own database, device CA, signing keys and admin token, and its tenant ID is baked into its keys. You run one `mdm-control` and drive it from `mdmctl tenants ...` or its console page.

## What creating a tenant does

1. Checks the DigitalOcean token, region and size before anything is billed.
2. Generates the tenant's root key and SSH host key, a random admin token and a random database password. They are stored encrypted with the master key.
3. Issues a signing key from the root key. Only the signing key goes to the server. The root key stays in `mdm-control`.
4. Reserves an IP, which becomes `MDM_PUBLIC_HOST`. It is known before the server boots and never changes, so the server can never come up on `localhost` or on an empty address.
5. Creates the droplet (Ubuntu 24.04) with a firewall that opens 8443 to everyone and SSH only to `--ssh-from`, then assigns the IP to it.
6. The first-boot script installs Docker, checks out the repository at the chosen version, writes `deploy/.env` and `deploy/keys/server`, checks them the way `scripts/upgrade-server.sh` does, and starts the stack. The image is built on the droplet, so this takes 10 to 20 minutes.
7. `mdm-control` connects over SSH and checks the server's host key against the one it generated. It waits for `/healthz`, reads the device CA over that SSH connection, calls the admin API from outside through the pinned CA, and mints a first enrollment string.

If the boot script fails, the tenant shows `failed` with the end of `/var/log/mdm-provision.log`. The droplet is kept so you can look at it. `tenants delete` cleans it up.

## Cost

Each tenant is one droplet. The default `s-1vcpu-2gb` costs about $12 a month (see [droplet pricing](https://www.digitalocean.com/pricing/droplets)). A reserved IP is free while it is assigned. Final snapshots taken on delete are billed per GB until you delete them in the DigitalOcean console. Don't use a 1 GB size, because building the image needs the memory.

## Running mdm-control

It can run on any always-on Linux machine, including the droplet that runs your own server.

```sh
make build                                     # bin/mdm-control, bin/mdmctl
sudo install -d -m 700 /var/lib/mdm-control
sudo tee /etc/mdm-control.env >/dev/null <<EOF
MDM_CONTROL_TOKEN=$(openssl rand -hex 32)
MDM_CONTROL_MASTER_KEY=$(openssl rand -base64 32)
DIGITALOCEAN_TOKEN=dop_v1_...
MDM_CONTROL_SSH_FROM=$(curl -fsS https://ifconfig.me)/32
EOF
sudo chmod 600 /etc/mdm-control.env
set -a; . /etc/mdm-control.env; set +a; sudo -E bin/mdm-control
```

- **Back up `MDM_CONTROL_MASTER_KEY` and `/var/lib/mdm-control` together.** The master key encrypts every tenant's root key and admin token. Without it, nobody can rotate a tenant's signing key, and devices would have to re-enroll after the current key expires (90 days by default).
- The DigitalOcean token needs to create and delete droplets, reserved IPs, firewalls, snapshots and SSH keys. A custom-scoped token with only those scopes is enough.
- The API and console listen on `127.0.0.1:8090` over plain HTTP. Reach them through an SSH tunnel (`ssh -L 8090:127.0.0.1:8090 you@host`, then open http://localhost:8090), or put a TLS proxy in front.
- `MDM_CONTROL_SSH_FROM` limits SSH to tenant servers to this machine. Without it, SSH is open to everyone but accepts keys only.
- Other settings: `--ref` (default version for new tenants, default `main`), `--repo`, `--state-dir`, `--image`.

## Commands

```sh
export MDM_CONTROL_URL=http://127.0.0.1:8090 MDM_CONTROL_TOKEN=...

mdmctl tenants create acme --name "Acme Corp" --region fra1 --wait   # prints address, admin token, enrollment
mdmctl tenants list
mdmctl tenants show acme
mdmctl tenants credentials acme                 # address, admin token, CA fingerprint
eval "$(mdmctl tenants credentials acme --env)" # then plain mdmctl works against acme's server
mdmctl tenants enrollment acme                  # a new single-use enrollment string
mdmctl tenants upgrade acme --ref v0.10.0 --wait
mdmctl tenants upgrade --all --ref v0.10.0      # one at a time, stops at the first failure
mdmctl tenants rotate-key acme                  # new signing key; devices keep working
mdmctl tenants suspend acme                     # powers the droplet off; data kept
mdmctl tenants resume acme
mdmctl tenants delete acme --confirm acme       # final snapshot, then deletes droplet, firewall, IP
```

Upgrades run `scripts/upgrade-server.sh` on the tenant's server over SSH. It backs up first and rolls back if the new version doesn't start. A branch name such as `main` means that branch's newest commit.

Devices on a tenant install and enroll exactly as in [Set up a fleet](../install/fleet.md), using the tenant's address and an enrollment string from `mdmctl tenants enrollment`.

## Limits of this version

- DigitalOcean only. Other providers go behind the same `Provider` interface (`internal/control/provider.go`).
- Tenant servers are reached by IP. Custom domains with automatic TLS, billing and customer self-service sign-up are not included.
- Final snapshots are not deleted automatically.
- If `mdm-control` restarts during an operation, that tenant is marked `failed` with what it was doing. Retry the operation, or delete the tenant.
