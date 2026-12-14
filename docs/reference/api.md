# HTTP API

Everything the console and `mdmctl` do goes through the server's HTTP API on port 8443. This page lists every route on `main` (0.16.0) and the role it needs. The feature pages explain the request bodies in context; follow the links.

## Calling the API

The server's TLS certificate is issued by its own device CA, so pass the CA to your client (download it from `/ca.crt`) or use `-k` for a quick test.

```sh
curl -s --cacert ca.crt https://mdm.example:8443/healthz

# The owner token from deploy/.env is always an admin
curl -s --cacert ca.crt -H "Authorization: Bearer $MDM_ADMIN_TOKEN" \
  https://mdm.example:8443/v1/admin/devices

# Or sign in as a console user and use the session token (valid 12 hours)
curl -s --cacert ca.crt -X POST https://mdm.example:8443/v1/auth/login \
  -d '{"user_name":"alice","password":"..."}'
# => {"token":"...","expires_at":"...","principal":{...}}
```

- **Authentication**: `Authorization: Bearer <token>`, where the token is `MDM_ADMIN_TOKEN` (the owner, always admin) or a session token from `/v1/auth/login`.
- **Roles**: `viewer` reads, `operator` changes devices and configuration, `admin` also manages users, SCIM and server-wide settings. A user's role is the highest of their own role and their user groups' roles; see [Users and roles](../people/users.md#roles). In the tables, *viewer / operator* means `GET` needs viewer and every other method needs operator.
- **Errors** are JSON: `{"code": "...", "message": "..."}` with a matching HTTP status. `401` means no or bad token, `403` a role that is too low.
- **Audit**: every change is written to the audit log with the actor (`admin` for the owner token, otherwise the user name). Read it at `GET /v1/admin/audit`.

## Public and device routes

| Route | Who | What |
| --- | --- | --- |
| `GET /healthz` | anyone | `ok`; used by the upgrade script and load balancers |
| `GET /ca.crt` | anyone | The device CA certificate |
| `GET /install.sh` | anyone | The install script devices run ([Enrollment](../devices/enrollment.md)) |
| `GET /downloads/{name}` | anyone | Agent packages served from the packages directory |
| `POST /v1/enroll` | device with an enrollment token | Exchange a token and CSR for a device certificate |
| `POST /v1/renew` | enrolled device (mTLS) | Re-key, for example to the ML-DSA-87 CA ([Post-quantum](../security/post-quantum.md)) |
| `GET /v1/ws` | enrolled device (mTLS) | The agent's WebSocket ([Architecture](../guide/architecture.md)) |
| `POST /v1/auth/login`, `POST /v1/auth/logout` | anyone | Console sign-in and sign-out |
| `POST /v1/auth/invite` | holder of an invite link | Accept an invitation and set a password |

## Devices

| Route | Role | Page |
| --- | --- | --- |
| `GET /v1/admin/devices`, `GET /v1/admin/devices/{id}` | viewer | [Inventory](../devices/inventory.md) |
| `GET /v1/admin/devices/{id}/status` | viewer | [Inventory](../devices/inventory.md) |
| `POST /v1/admin/enrollment-tokens` | operator | [Enrollment](../devices/enrollment.md) |
| `POST /v1/admin/devices/{id}/revoke` | operator | [Remote commands](../devices/remote-commands.md) |
| `POST /v1/admin/devices/{id}/actions`, `GET .../commands` | operator / viewer | [Remote commands](../devices/remote-commands.md) |
| `DELETE /v1/admin/devices/{id}` | operator | [Lifecycle](../people/lifecycle.md) |
| `GET /v1/admin/devices/{id}/timeline` | viewer | [Lifecycle](../people/lifecycle.md) |
| `PUT /v1/admin/devices/{id}/details` | operator | [Assignments](../people/assignments.md) |
| `PUT /v1/admin/devices/{id}/user` | operator | [Assignments](../people/assignments.md) |
| `DELETE /v1/admin/devices/{id}/review` | operator | [Lifecycle](../people/lifecycle.md) |
| `GET /v1/admin/prestage`, `GET /v1/admin/prestage/{id}` | viewer | [Assignments](../people/assignments.md) |
| `POST /v1/admin/prestage`, `POST .../prestage/import`, `PUT`/`DELETE .../prestage/{id}` | operator | [Assignments](../people/assignments.md) |
| `POST /v1/admin/assignments/import` | operator | [Assignments](../people/assignments.md) |
| `GET /v1/admin/versions` | viewer | [Agent updates](../devices/agent-updates.md) |
| `POST /v1/admin/agent-updates` | operator | [Agent updates](../devices/agent-updates.md) |
| `PUT /v1/admin/settings/agent-updates` | admin | [Agent updates](../devices/agent-updates.md) |

## Configuration

| Route | Role | Page |
| --- | --- | --- |
| `GET /v1/admin/catalog` | viewer | The restriction catalog the console's form builder renders |
| `GET /v1/admin/profiles`, `GET /v1/admin/profiles/{name}` | viewer | [Profiles](../configuration/profiles.md) |
| `PUT`/`DELETE /v1/admin/profiles/{name}` | operator | [Profiles](../configuration/profiles.md) |
| `PUT /v1/admin/profiles/{name}/assignments` | operator | [Profiles](../configuration/profiles.md) |
| `GET /v1/admin/profiles/{name}/yaml` | viewer | Export as YAML |
| `POST /v1/admin/profiles/yaml/parse`, `.../yaml/render` | viewer | YAML to JSON and back (the console's YAML tab) |
| `GET /v1/admin/groups`, `GET /v1/admin/groups/{name}` | viewer | [Groups](../configuration/groups.md) |
| `PUT`/`DELETE /v1/admin/groups/{name}` | operator | [Groups](../configuration/groups.md) |
| `POST /v1/admin/groups/preview` | viewer | Which devices a smart group would match |
| `GET /v1/admin/inventory/fields` | viewer | Fields smart groups can use |
| `GET /v1/admin/attributes`, `GET /v1/admin/attributes/{name}` | viewer | [Extension attributes](../configuration/extension-attributes.md) |
| `PUT`/`DELETE /v1/admin/attributes/{name}` | operator | [Extension attributes](../configuration/extension-attributes.md) |
| `PUT /v1/admin/devices/{id}/attributes/{name}` | operator | Set a text or pop-up value |

## Automation

| Route | Role | Page |
| --- | --- | --- |
| `GET /v1/admin/scripts`, `GET /v1/admin/scripts/{name}` | viewer | [Scripts](../automation/scripts.md) |
| `PUT`/`DELETE /v1/admin/scripts/{name}` | operator | [Scripts](../automation/scripts.md) |
| `GET /v1/admin/policies`, `GET /v1/admin/policies/{name}` | viewer | [Policies](../automation/policies.md) |
| `PUT`/`DELETE /v1/admin/policies/{name}` | operator | [Policies](../automation/policies.md) |
| `POST /v1/admin/policies/{name}/flush` | operator | [Policies](../automation/policies.md#flush) |
| `GET /v1/admin/policies/{name}/runs`, `GET /v1/admin/devices/{id}/policy-runs` | viewer | [Policies](../automation/policies.md#run-logs) |

## People and settings

| Route | Role | Page |
| --- | --- | --- |
| `GET /v1/admin/me` | viewer | Who you are signed in as |
| `PUT /v1/admin/me/password` | viewer | Change your own password |
| `GET /v1/admin/users`, `GET /v1/admin/users/{id}` | viewer | [Users and roles](../people/users.md) |
| `POST /v1/admin/users`, `PUT`/`DELETE /v1/admin/users/{id}` | admin | [Users and roles](../people/users.md) |
| `PUT /v1/admin/users/{id}/password` | admin | Set a user's console password |
| `POST /v1/admin/users/{id}/invite`, `.../suspend`, `.../activate`, `.../deprovision` | admin | [Lifecycle](../people/lifecycle.md) |
| `GET /v1/admin/users/{id}/timeline` | viewer | [Lifecycle](../people/lifecycle.md) |
| `GET /v1/admin/user-groups`, `GET /v1/admin/user-groups/{id}` | viewer | [Users and roles](../people/users.md) |
| `POST /v1/admin/user-groups`, `PUT`/`DELETE /v1/admin/user-groups/{id}` | admin | [Users and roles](../people/users.md) |
| `GET /v1/admin/scim`, `POST /v1/admin/scim/tokens`, `DELETE /v1/admin/scim/tokens/{id}` | admin | [Okta SCIM](../people/okta-scim.md) |
| `GET /v1/admin/security` | viewer | [CNSA 2.0 and FIPS compliance](../security/compliance.md): server and per-device crypto posture |
| `GET /v1/admin/settings/crypto` | viewer | [CNSA 2.0 and FIPS compliance](../security/compliance.md#enforcing-cnsa-2-0) |
| `PUT /v1/admin/settings/crypto` | admin | Switch the crypto profile `compatible` / `cnsa2` |
| `GET /v1/admin/settings/lifecycle` | viewer | [Lifecycle](../people/lifecycle.md) |
| `PUT /v1/admin/settings/lifecycle` | admin | [Lifecycle](../people/lifecycle.md) |
| `GET /v1/admin/audit` | viewer | The audit log |

## SCIM 2.0

Under `/scim/v2`, authenticated with a SCIM bearer token made in the console (not a session or the owner token). See [Okta SCIM](../people/okta-scim.md).

| Route | What |
| --- | --- |
| `GET /scim/v2/ServiceProviderConfig`, `ResourceTypes`, `Schemas` | Discovery |
| `GET`, `POST /scim/v2/Users`; `GET`, `PUT`, `PATCH`, `DELETE /scim/v2/Users/{id}` | Users. `DELETE` deprovisions (soft delete), it does not purge |
| `GET`, `POST /scim/v2/Groups`; `GET`, `PUT`, `PATCH`, `DELETE /scim/v2/Groups/{id}` | Groups, which become user groups |
