# Users and roles

linux-mdm keeps a directory of users and user groups for each tenant. A
user can:

- **own devices**: assign a user on a device's page. Smart groups can
  then use the owner's fields (see below).
- **sign in to the console** with a user name and password, if they have
  a console role.

Users come from the console or from an identity provider such as Okta
over SCIM 2.0 ([Okta SCIM](./okta-scim.md)). The owner login, the `MDM_ADMIN_TOKEN` the server starts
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
[Lifecycles](./lifecycle.md) for user states, invites and offboarding.

**Passwords for Okta users.** Signing in with Okta (OIDC SSO) isn't built yet,
so an admin sets a console password for each Okta user who should sign
in (Users → the user → *Set password*). Okta never sends or sets these
passwords. Users change their own on *Your account*.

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
- User states, invites and timelines: see [Lifecycles](./lifecycle.md)

`mdmctl` keeps using `MDM_ADMIN_TOKEN`.
