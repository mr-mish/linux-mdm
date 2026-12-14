# mdmctl

`mdmctl` is the command-line tool for admins. It makes keys (offline), and talks to a server's admin API for everything else: enrollment strings, devices and remote actions, profiles, groups, attributes, scripts, policies, lifecycles, agent updates and the audit log. It also drives `mdm-control` for [multi-tenancy](../operations/multi-tenancy.md).

Everything `mdmctl` does can also be done in the console, and the YAML files it applies are the same ones the console uploads and downloads.

## Get it

- Build it: `make build` puts it in `bin/mdmctl` (static binaries for amd64 and arm64 with `make cross`).
- Or use the one in the server image, without installing Go:

  ```sh
  docker compose -f deploy/docker-compose.yml exec server mdmctl ...
  ```

  Inside the container, set `MDM_SERVER=https://localhost:8443`, `MDM_CA_FILE=/data/ca.crt` and `MDM_ADMIN_TOKEN`.

## Connect it to a server

```sh
export MDM_SERVER=https://192.168.1.50:8443
export MDM_ADMIN_TOKEN=...                 # from deploy/.env
export MDM_CA_FILE=./ca.crt                # docker compose -f deploy/docker-compose.yml cp server:/data/ca.crt .
mdmctl devices list
```

`mdmctl` uses the owner token, so it always acts as admin; the audit log records its changes as `admin`. It trusts only the CA in `MDM_CA_FILE` and offers post-quantum key exchanges (it may talk to a server one release behind, so it also offers X25519MLKEM768).

For a tenant made by `mdm-control`, `eval "$(mdmctl tenants credentials SLUG --env)"` sets all three.

## Commands

### Keys (offline, no server needed)

| Command | What it does |
| --- | --- |
| `keys init --out DIR [--tenant default] [--valid-days 90] [--classical-only]` | New tenant: Ed25519 and ML-DSA-87 root keys in `DIR/root`, signing keys in `DIR/server`. `--classical-only` skips ML-DSA-87. |
| `keys rotate --root DIR/root/root.key --server-dir DIR/server [--valid-days 90]` | New signing key certified by the root. Devices keep working without re-enrolling. Restart the server afterwards. |
| `keys pq-init --root DIR/root/root.key --server-dir DIR/server` | Adds an ML-DSA-87 root to a tenant made before 0.14.0. Devices pin it without re-enrolling. |

The key commands read and write files on the host, so `exec` into the running server does not work for them (only `deploy/keys/server` is mounted, read-only). On a server without its own `mdmctl`, mount `deploy/keys` into a one-off container, then give the files back to the server's user:

```sh
docker compose -f deploy/docker-compose.yml run --rm --no-deps --user 0 \
  -v "$PWD/deploy/keys:/k" --entrypoint mdmctl server \
  keys pq-init --root /k/root/root.key --server-dir /k/server
sudo chown -R 65532:65532 deploy/keys/server
docker compose -f deploy/docker-compose.yml restart server
```

See [Signing keys](../security/signing-keys.md).

### Enrollment and devices

| Command | What it does |
| --- | --- |
| `token create [--label NAME] [--ttl-hours 24]` | Prints an enrollment string (`mdm1:...`). Single use; up to 720 hours. |
| `devices list` | Every device with OS, arch, agent version, state, online, user and last seen. |
| `devices show DEVICE_ID` | Declarations with their states and reasons, and inventory. |
| `devices action DEVICE_ID lock\|reenroll\|retire\|update_agent\|lost_mode\|clear_lost_mode [--wait]` | Queues a remote action; `--wait` waits for the result. |
| `devices commands DEVICE_ID` | Remote actions and their results. |
| `devices revoke DEVICE_ID` | The device certificate stops working at once. |
| `devices lost DEVICE_ID [--message TEXT] [--phone NUMBER]`, `devices found DEVICE_ID` | Lost mode on and off. |
| `devices assign DEVICE_ID USER\|none` | Primary user (ID, user name or email). |
| `devices set DEVICE_ID [--ownership company\|personal\|shared] [--asset-tag TAG]` | Ownership and asset tag. |
| `devices review-done DEVICE_ID` | Clears "needs review". |
| `devices history DEVICE_ID` | Timeline across re-enrollments. |
| `devices delete DEVICE_ID` | Deletes a retired, revoked or replaced record. |
| `devices import-assignments FILE.csv [--dry-run]` | Bulk assign (`device,user,ownership,asset_tag`). |

### Agent versions

| Command | What it does |
| --- | --- |
| `agents versions` | Server and agent version, devices per agent version. |
| `agents update DEVICE_ID\|--all` | Update agents now. |
| `agents auto-update on\|off` | Automatic updates on connect (default on). |

### Profiles and the catalog

| Command | What it does |
| --- | --- |
| `profile apply -f FILE.yaml` | Create or update a profile, and assign it if the file has `assign_to`. |
| `profile export NAME` | Print a profile as YAML. |
| `profile assign NAME [--all] [--group G ...] [--device ID ...] [--exclude-group K ...] [--exclude-device ID ...]` | Set the scope. |
| `profile unassign NAME`, `profile list`, `profile delete NAME` | |
| `catalog list` | Every restriction domain and its settings. |

### Groups, attributes and inventory

| Command | What it does |
| --- | --- |
| `group list`, `group show NAME` | Groups; criteria and members. |
| `group apply -f FILE.yaml`, `group delete NAME` | Static or smart group. |
| `attribute list`, `attribute apply -f FILE.yaml`, `attribute delete NAME` | Extension attributes. |
| `attribute set DEVICE NAME VALUE` | Value of a text or pop-up attribute on a device. |
| `inventory fields` | Fields smart group criteria can use, with their types. |

### Scripts and policies

| Command | What it does |
| --- | --- |
| `script list`, `script show NAME`, `script apply -f FILE.yaml`, `script delete NAME` | The script library. |
| `policy list`, `policy show NAME` | Policies; what one does and its last runs. |
| `policy apply -f FILE.yaml`, `policy delete NAME` | |
| `policy runs [NAME] [--device ID] [--output]` | Run history, with output. |
| `policy flush NAME [--device ID]` | Clear run history so it runs again. |

### Users and lifecycles

| Command | What it does |
| --- | --- |
| `users list`, `users history USER` | |
| `users invite USER` | Prints a one-time link to set a console password. |
| `users suspend USER`, `users activate USER`, `users deprovision USER` | |
| `prestage list`, `prestage add [--serial S] [--machine-id M] [--hostname H] [--user U] [--ownership O] [--asset-tag T] [--group G ...] [--note TEXT]`, `prestage delete ID` | Pre-stage records. |
| `prestage import FILE.csv [--dry-run]` | `serial,machine_id,hostname,user,ownership,asset_tag,groups,note` |
| `lifecycle show`, `lifecycle set [--inactive-days N] [--offboarding none\|flag\|lost_mode\|retire] [--lost-message TEXT] [--lost-phone NUMBER] [--reenroll-keep-user true\|false] [--auto-assign true\|false]` | Lifecycle settings. |

### Audit

`audit list` prints the audit log: who did what to which object, newest first.

### Tenants (mdm-control)

Uses `MDM_CONTROL_URL` and `MDM_CONTROL_TOKEN`: `tenants list|create|show|credentials|enrollment|upgrade|rotate-key|suspend|resume|delete`. See [Multi-tenancy](../operations/multi-tenancy.md#commands).

## Tips

- Keep your profiles, groups, scripts and policies as YAML files in a Git repository and `apply` them from CI or by hand. `apply` creates or updates, so it is safe to run again.
- `mdmctl profile export NAME > NAME.yaml` turns a profile built in the console into a file.
- YAML errors name the line: `line 14 (security.ssh): max_auth_tries must be between 1 and 10`.
