# Users, roles and Okta SCIM

linux-mdm keeps a directory of users and user groups for each tenant. A
user can:

- **own devices**: assign a user on a device's page. Smart groups can
  then use the owner's fields (see below).
- **sign in to the console** with a user name and password, if they have
  a console role.

Users come from the console or from an identity provider such as Okta
over SCIM 2.0. The owner login, the `MDM_ADMIN_TOKEN` the server starts
with, always works and always has the admin role. Keep it for emergencies
and make yourself an admin user for day-to-day work.

## Roles

| Role | Can |
| --- | --- |
| Viewer | See everything. Change nothing. |
| Operator | Change devices, profiles, policies, scripts, groups and attributes; make enrollment tokens; run remote actions and agent updates. |
| Admin | Everything operators can, plus users, user groups, SCIM tokens and server settings (automatic agent updates). |

A user's role is the highest of the role set on them and the roles of
the groups they belong to. Map an Okta group to a role once (Users →
Groups → the group → *Role it gives its members*) and everyone Okta puts
in that group gets it. Inactive users have no role.

Removing someone from the group, deactivating them in Okta, or setting a
new password ends their console sessions at once (sessions otherwise last
12 hours). Five wrong passwords for a user name lock it for 15 minutes.

Deactivating or deleting a user in Okta *deprovisions* them: the record
stays (so their devices keep their history), SCIM no longer sees a
deleted one, and the offboarding rule runs on their devices. See
[LIFECYCLE.md](LIFECYCLE.md) for user states, invites and offboarding.

**Passwords for Okta users.** Signing in with Okta (SSO) isn't built yet,
so an admin sets a console password for each Okta user who should sign
in (Users → the user → *Set password*). Okta never sends or sets these
passwords. Users change their own on *Your account*.

## Connecting Okta

1. **Make the SCIM endpoint reachable.** Okta calls
   `https://<server>/scim/v2` from the internet and only accepts a
   publicly trusted certificate. The server's own certificate is signed
   by its device CA, so put a reverse proxy with a real certificate in
   front of `/scim/` (next section).
2. **Make a token.** Console → Users → *Okta SCIM* → *New token*. Copy
   it; it is shown once. Tokens can be revoked there.
3. **In Okta** (Admin → Applications → Browse App Catalog), add **SCIM
   2.0 Test App (Header Auth)**, or turn on SCIM in an app of your own.
   Under *Provisioning → Integration*:
   - Base URL: `https://mdm.example.com/scim/v2`
   - API token: the token from step 2 (Okta sends it as
     `Authorization: Bearer <token>`)
   - Unique identifier for users: `userName`

   *Test API Credentials* should pass. Then under *Provisioning → To App*
   turn on **Create Users**, **Update User Attributes** and **Deactivate
   Users**.
4. **Assign** people or groups to the app, and use **Push Groups** for
   the groups you want here (for example `MDM Admins`, `MDM Operators`).
5. **Back in the console**, give the pushed groups a role and set
   passwords for people who should sign in.

What is kept from Okta: `userName`, `externalId`, given and family name,
`displayName`, primary email, `title`, `active` and the enterprise
extension's `department`. Other attributes Okta sends are accepted and
ignored. Users and groups from Okta show an *Okta* badge; the console can
change only their role (and a user's password), since Okta would
overwrite anything else.

### A proxy for /scim/ with Caddy

You need a DNS name pointing at the server, e.g. `mdm.example.com`, and
ports 80 and 443 open. On the droplet:

```sh
sudo apt install -y caddy
curl -sk https://localhost:8443/ca.crt | sudo tee /etc/caddy/mdm-ca.crt >/dev/null
sudo tee /etc/caddy/Caddyfile >/dev/null <<'CADDY'
mdm.example.com {
	handle /scim/* {
		reverse_proxy https://localhost:8443 {
			transport http {
				tls_trust_pool file /etc/caddy/mdm-ca.crt
			}
		}
	}
	respond 404
}
CADDY
sudo systemctl reload caddy
```

Caddy gets a Let's Encrypt certificate for the name and forwards only
SCIM requests; devices and the console keep using port 8443. Check it with
`curl -H "Authorization: Bearer <token>" https://mdm.example.com/scim/v2/ServiceProviderConfig`.

## Smart groups by owner

When a device has a user, these inventory fields exist for smart group
criteria:

| Field | Value |
| --- | --- |
| `user.username` | user name |
| `user.email` | email |
| `user.full_name` | display name, or first and last name |
| `user.department` | department |
| `user.title` | title |
| `user.groups` | the user's groups, joined by `, ` (use *like*) |
| `user.active` | `true` or `false` |
| `user.state` | `invited`, `active`, `suspended` or `deprovisioned` |

For example `user.department is Engineering` or `user.groups like MDM
Admins`. Groups are re-evaluated whenever users, groups or assignments
change, so a profile scoped to such a group follows Okta.

## API

Console API (bearer token = a session token or the admin token):

- `POST /v1/auth/login` `{user_name, password}` → `{token, expires_at, principal}`; `POST /v1/auth/logout`
- `GET /v1/admin/me`, `PUT /v1/admin/me/password`
- `GET|POST /v1/admin/users`, `GET|PUT|DELETE /v1/admin/users/{id}`, `PUT /v1/admin/users/{id}/password`
- `GET|POST /v1/admin/user-groups`, `GET|PUT|DELETE /v1/admin/user-groups/{id}`
- `GET /v1/admin/scim`, `POST /v1/admin/scim/tokens`, `DELETE /v1/admin/scim/tokens/{id}`
- `PUT /v1/admin/devices/{id}/user` `{user_id}` (empty clears; a deprovisioned user is refused)
- User states, invites and timelines: see [LIFECYCLE.md](LIFECYCLE.md)

SCIM 2.0 (bearer token = a SCIM token), under `/scim/v2`:
`ServiceProviderConfig`, `ResourceTypes`, `Schemas`, and `Users` and
`Groups` with GET (list and by id), POST, PUT, PATCH and DELETE. Lists
take `startIndex` and `count` (at most 200) and filters of the form
`attribute eq "value"` (users: `userName`, `externalId`, `id`,
`emails.value`, `displayName`; groups: `displayName`, `externalId`, `id`,
`members.value`). Bulk, sorting and ETags aren't supported.

`mdmctl` keeps using `MDM_ADMIN_TOKEN`.
