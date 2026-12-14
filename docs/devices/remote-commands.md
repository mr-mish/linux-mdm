# Remote commands

Remote commands (remote actions) are one-off instructions for one device. They are signed like profiles, delivered over the device's live connection, and run at most once.

## The actions

| Action | Console | On the device | Notes |
| --- | --- | --- | --- |
| `lock` | **Lock** | `loginctl lock-sessions`: every desktop session locks. | Fails cleanly where there is no logind (some containers). The next login unlocks as usual. |
| `reenroll` | **Re-enroll** | Makes a new private key, gets a certificate for it from `POST /v1/renew` over its current mutual-TLS identity, switches to it and reconnects. | The old certificate stops working at once. The certificate serial on the device page changes. Use it to renew a certificate or after a suspected key leak. |
| `retire` | **Retire** | Removes managed configuration (every domain whose plugin can remove), turns Lost mode off, reports back, deletes its enrollment and stops. | The server marks the device retired and revoked. What stays: firewall, packages, services, updates and other switched state (each domain's catalog entry says). The record and its history remain under **Removed devices**. |
| `lost_mode` | **Lost mode** | Locks every session and keeps re-locking it, refuses new logins with a message via `/etc/nologin`, and shows the message and phone number as a notification. Survives reboots. | Message up to 500 characters, phone up to 64; empty uses the lifecycle defaults. See [Lost mode](../people/lifecycle.md#lost-mode). |
| `clear_lost_mode` | **Found** | Ends Lost mode. | Refused if the device isn't in Lost mode. |
| `update_agent` | **Update agent** | Installs the server's agent package. | See [Agent version updates](./agent-updates.md). |

**Revoke** is not a command: it happens on the server only. The device's certificate is refused from that moment, the agent stops (exit code 3) and managed configuration stays. Use retire to clean a device up; use revoke when you can't trust it to listen.

Remote wipe is not part of v1.

## Command states

```text
pending ──(device connected, command written)──▶ sent ──▶ succeeded
   │                                              │   └──▶ failed
   └────────── (update for a version no longer shipped) ──▶ cancelled
```

- **pending**: queued; the device is offline. It is sent as soon as the device connects.
- **sent**: delivered. If the device reconnects before answering, the server sends it again; the agent recognises the ID and answers with its stored result instead of running it twice.
- **succeeded** / **failed**: with the agent's detail, for example `all sessions locked`, `loginctl is not available`, or for retire `left behind: …`.
- **cancelled**: only for agent updates whose version the server no longer ships.

A finished command never reopens, even if a late `sent` arrives. Re-enroll is marked succeeded when the device actually renews through `/v1/renew`, not on the agent's word.

## How a command is protected

1. The server signs the command (ID, tenant, device, action, issue time, and the action's data) with the tenant signing key, Ed25519 and ML-DSA-87.
2. The agent checks the signature chain to its pinned root, that the command names this device and tenant, and that the ID is new.
3. The result goes back on the same connection and lands in the audit log as `device.action.ACTION.succeeded` or `.failed`, after the `device.action.ACTION` entry for whoever asked.

So even a compromised network path, or a server without the root key, can't make a device run something the tenant's signing key didn't sign.

## Sending commands

Console: the device page has the action buttons and a **Remote actions** history with states and details. Lost mode asks for the message and phone.

CLI:

```sh
mdmctl devices action dev_... lock --wait
mdmctl devices action dev_... reenroll
mdmctl devices action dev_... retire --wait
mdmctl devices lost dev_... --message "Please return to IT, 3rd floor" --phone "+1 555 0100"
mdmctl devices found dev_...
mdmctl devices commands dev_...          # history
mdmctl devices revoke dev_...
```

API (operator role):

```http
POST /v1/admin/devices/{id}/actions
{"action": "lost_mode", "message": "…", "phone": "…"}
→ 202 {"id": "cmd_…", "action": "lost_mode", "state": "pending" | "sent", …}

GET  /v1/admin/devices/{id}/commands
POST /v1/admin/devices/{id}/revoke
```

Errors you may see: `409 revoked` (the device is revoked, retired or replaced), `409 not_lost`, `409 up_to_date`, `409 manual_update`, `409 in_progress`, `409 no_packages`.

## Know-how

- **Lock vs Lost mode.** Lock is a one-time screen lock; the user signs back in. Lost mode keeps the device unusable for non-root users until you turn it off. Use Lost mode for a missing laptop, lock for "you left your screen open".
- **Retire before re-imaging.** Retiring first takes managed settings off and leaves a clean record; the re-imaged machine then enrolls with a new string and inherits the history if its machine ID is the same.
- **Offline devices.** Any action can be queued. The device page shows `pending` until the device comes back.
- **Bulk actions.** There is no bulk action endpoint; loop over `mdmctl devices list` output, or for leavers use the [offboarding rule](../people/lifecycle.md#offboarding), which sends Lost mode or retire for you.
