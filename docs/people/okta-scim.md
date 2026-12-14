# Okta SCIM

Okta (or any SCIM 2.0 client) can create, update, deactivate and delete linux-mdm users and push groups, so the console's directory follows your identity provider. Map an Okta group to a role once and everyone Okta puts in that group gets it. Deprovisioning in Okta runs the [offboarding rule](./lifecycle.md#offboarding) on the person's devices.

## Connect Okta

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

## A proxy for /scim/ with Caddy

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

## What deprovisioning does

Deactivating or deleting a user in Okta *deprovisions* them in linux-mdm: they can't sign in, their sessions end, they can't be given devices, and the offboarding rule runs on their devices. The record stays, so their devices keep their history. A user Okta deletes is hidden from SCIM but kept as deprovisioned; if Okta pushes the same user name again, the same record comes back. Only Okta can reactivate an Okta user it deprovisioned. See [Lifecycles](./lifecycle.md#user-states).

## SCIM API

SCIM 2.0 (bearer token = a SCIM token), under `/scim/v2`:
`ServiceProviderConfig`, `ResourceTypes`, `Schemas`, and `Users` and
`Groups` with GET (list and by id), POST, PUT, PATCH and DELETE. Lists
take `startIndex` and `count` (at most 200) and filters of the form
`attribute eq "value"` (users: `userName`, `externalId`, `id`,
`emails.value`, `displayName`; groups: `displayName`, `externalId`, `id`,
`members.value`). Bulk, sorting and ETags aren't supported.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| *Test API Credentials* fails in Okta | The URL must end in `/scim/v2`, be reachable from the internet on 443, and have a publicly trusted certificate (the proxy). `curl -H "Authorization: Bearer <token>" https://mdm.example.com/scim/v2/ServiceProviderConfig` from outside must answer. |
| 401 from SCIM | The token was revoked or mistyped; make a new one under Users → Okta SCIM. |
| Users arrive but can't sign in | Expected: set a console password for them (Users → the user → Set password), and give them a role directly or through a pushed group. |
| A pushed group has no effect | Give the group a role: Users → Groups → the group → *Role it gives its members*. |
| Changes made in the console come back | Okta owns Okta users' attributes; change them in Okta. The console can change only the role and password. |
