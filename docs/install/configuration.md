# Server configuration

Every `mdm-server` setting is a command-line flag with an environment variable of the same meaning. The Compose stack sets them from `deploy/.env`; when you run the binary yourself, use whichever you prefer.

## mdm-server

| Flag | Environment | Default | Meaning |
| --- | --- | --- | --- |
| `--public-url` | `MDM_PUBLIC_URL` | (required) | The HTTPS URL devices use to reach the server, such as `https://mdm.example.com:8443`. Enrollment strings carry it and the server certificate is issued for its host. Compose builds it as `https://${MDM_PUBLIC_HOST}:8443`. |
| `--admin-token` | `MDM_ADMIN_TOKEN` | (required for the console and API) | The owner login. At least 16 characters. Always has the admin role. |
| `--listen` | `MDM_LISTEN` | `:8443` | Address to listen on. |
| `--database-url` | `MDM_DATABASE_URL` | empty | Postgres URL. Empty uses an in-memory store that loses everything on restart. |
| `--data-dir` | `MDM_DATA_DIR` | `/var/lib/linux-mdm-server` | Device CAs and the install ID. Compose: `/data` on volume `deploy_serverdata`. |
| `--keys-dir` | `MDM_KEYS_DIR` | `/etc/linux-mdm-server/keys` | The signing keys from `mdmctl keys init` (`signing.key`, `signing.cert.json`, `root.pub.json`, and the ML-DSA-87 files). Compose: `deploy/keys/server` mounted read-only at `/keys`. |
| `--downloads-dir` | `MDM_DOWNLOADS_DIR` | empty (the image sets it) | Agent `.deb` and `.rpm` packages served to `install.sh` and self-updates. The image ships them in `/usr/share/linux-mdm/downloads`. |
| `--extra-hosts` | `MDM_EXTRA_HOSTS` | empty | Comma-separated extra DNS names or IPs for the server certificate, for example a second name devices may use. |
| `--check-in` | `MDM_CHECK_IN` | `15m` | How often devices run recurring check-in policies: `5m`, `15m`, `30m` or `60m`. See [Policies](../automation/policies.md#triggers). |
| `--allow-empty-store` | `MDM_ALLOW_EMPTY_STORE` | off | Start even if the database is new while the data directory is not, or the other way round. Only to start over on purpose. |
| `--debug` | `MDM_DEBUG` | off | Debug logging. |
| `--version` | | | Print the version and exit. |

Compose-only settings in `deploy/.env`:

| Variable | Meaning |
| --- | --- |
| `MDM_PUBLIC_HOST` | Host part of the public URL. Required; Compose refuses to start without it. |
| `MDM_ADMIN_TOKEN` | As above. Required. |
| `MDM_DB_PASSWORD` | Postgres password, used when the database is first created. Default `mdm`. Servers made by `mdm-control` get a random one. |

`scripts/upgrade-server.sh` reads `MDM_KEEP_BACKUPS` (default 10) from the environment.

## Settings kept in the database

A few settings live in the database and are changed in the console or API rather than at start-up:

| Setting | Where | Default |
| --- | --- | --- |
| Update agents automatically | Devices → Versions card; `mdmctl agents auto-update on\|off`; `PUT /v1/admin/settings/agent-updates` | on |
| Lifecycle settings: inactive days, offboarding rule, Lost mode message and phone, keep user on re-enroll, auto-assign | Lifecycle page; `mdmctl lifecycle set`; `PUT /v1/admin/settings/lifecycle` | see [Lifecycles](../people/lifecycle.md#settings) |

## mdm-agent

The agent reads `/etc/default/mdm-agent` (an `EnvironmentFile` of its systemd unit):

| Variable | Default | Meaning |
| --- | --- | --- |
| `MDM_RECONCILE_INTERVAL` | `5m` | How often the agent re-checks every declaration for drift. At least `10s`. `30s` makes demos livelier. |
| `HTTPS_PROXY`, `NO_PROXY` | | Honoured for enrollment, the WebSocket, downloads and probes. Behind a proxy the agent gets the server's ECDSA chain instead of the ML-DSA-87 one ([why](../security/post-quantum.md#known-limits)). |

Flags: `--state-dir` (default `/var/lib/linux-mdm`), `--interval` (same as `MDM_RECONCILE_INTERVAL`), `--debug`. See [The agent](../devices/agent.md).

## mdmctl

| Variable | Meaning |
| --- | --- |
| `MDM_SERVER` | Server URL, such as `https://192.168.1.50:8443`. |
| `MDM_ADMIN_TOKEN` | The owner token. |
| `MDM_CA_FILE` | The server CA (`ca.crt`) to trust. |
| `MDM_CONTROL_URL`, `MDM_CONTROL_TOKEN` | For `mdmctl tenants`, the `mdm-control` API. |

See [mdmctl](./mdmctl.md).

## mdm-control

Flags and environment for the multi-tenant control plane (`--listen`/`MDM_CONTROL_LISTEN`, `--state-dir`, `--repo`, `--ref`, `--ssh-from`, `--image`, and `MDM_CONTROL_TOKEN`, `MDM_CONTROL_MASTER_KEY`, `DIGITALOCEAN_TOKEN`) are on [Multi-tenancy](../operations/multi-tenancy.md#running-mdm-control).
