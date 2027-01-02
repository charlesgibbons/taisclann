# SCIM provisioning

With **SCIM 2.0** (RFC 7643 and RFC 7644), your identity provider manages Taisclann's accounts for you:

- people **assigned** to Taisclann at the provider get an account before they ever sign in;
- changes to their **name or email** at the provider reach Taisclann;
- their **groups** at the provider give their **roles** in Taisclann, through the provider's group mapping, as soon as membership changes;
- **disabling or removing** someone at the provider disables or deletes their Taisclann account, **ends their sessions and revokes their API tokens at once**. Leavers lose access as soon as HR or IT acts, not at their next attempt to sign in.

SCIM works alongside [single sign-on](SSO.md): the provider provisions the accounts, and people sign in to them through the same provider. It is set up per identity provider, so Entra ID can manage its people and Okta its own.

## Turning it on

1. Set the provider up for single sign-on first ([SSO.md](SSO.md)), with its **group mapping** if groups should give roles.
2. In **Administration → Sign-in & identity**, under the provider, choose **Turn on SCIM**.
3. Taisclann shows two values, once:
   - the **SCIM address** (tenant URL): `https://<your Taisclann>/scim/v2`
   - a **secret token**, starting `tcscim_`
4. Give both to the provider (the steps for each are below), and start provisioning.

The provider's card then shows when the token was made and last used, and how many accounts and groups the provider has provisioned. **New token** replaces the token (the old one stops working at once, so update the provider straight away). **Turn off** stops the token; accounts and groups already provisioned stay as they are, and can be managed in Taisclann again.

The token is kept only as a hash. Each provider has its own token, which reaches only that provider's accounts. Invalid tokens from one address are rate-limited.

## What the provider manages

**Accounts.** A provider sees and manages only single sign-on accounts that belong to it:

- accounts it provisioned;
- accounts an administrator created for that provider;
- accounts an administrator created for single sign-on with *any* provider, which the provider adopts the first time it finds them (by email) and manages from then on.

It never sees password accounts, service accounts, or another provider's accounts. If the provider tries to create someone whose email belongs to a password account, Taisclann refuses with a conflict, so a provider cannot take over an account that signs in another way.

| SCIM attribute | Taisclann |
| --- | --- |
| `userName` | Kept as given; also the email address if it is one |
| `emails` (the primary, or the first) | The account's email address, used to link the first single sign-on |
| `displayName`, or `name.givenName` and `name.familyName` | The name shown in Taisclann |
| `externalId` | Kept, and searchable (Entra ID's object ID, for example) |
| `active` | `false` disables the account; `true` enables it again |
| Others (title, phone numbers, the enterprise extension) | Accepted and ignored |

Taisclann identifies people by email, so every account needs an email address, in `emails` or as the `userName`.

**Groups.** The provider can push groups and their members. A group's roles come from the provider's group mapping in Taisclann, matched by the group's **display name** or its **external ID**. So with a mapping from `Taisclann Architects` to Architect, adding someone to that group at the provider makes them an Architect in Taisclann within the provider's next sync, and removing them takes it away.

- Someone in several mapped groups gets all their roles.
- Someone in no mapped group gets the provider's default role, or no roles if the provider refuses people in no mapped group.
- When a provider has no group mapping, SCIM groups are kept but roles are left to administrators. New accounts get the default role.
- Roles given by SCIM groups are not changed when the person signs in, even if the ID token carries no groups.
- **The last administrator always keeps their role**, and the last active administrator cannot be disabled or deleted by SCIM (Taisclann answers `409`). Make another administrator first.

Every change is in the audit log as made by *SCIM from* the provider: accounts created, updated, disabled and deleted, groups and their members, and the roles that changed because of them.

## Deprovisioning

| At the provider | In Taisclann |
| --- | --- |
| Disable the person, or unassign them from Taisclann (Entra ID, Okta) | The account is **disabled**: their sessions end and their API tokens are revoked at once. Single sign-on refuses them. Their name stays on what they wrote and in the audit log |
| Enable them again | The account is enabled. Revoked API tokens stay revoked |
| Delete the person (a hard delete) | The account is **deleted**, after its sessions end and its tokens are revoked |

Most providers disable first and delete later, which suits an audit trail: a disabled account keeps its history visible under **Administration → Users**.

## Setting up each provider

### Microsoft Entra ID

1. In the Entra admin centre, open **Enterprise applications** and the Taisclann application you made for single sign-on (or **New application → Create your own application → Integrate any other application you don't find in the gallery**).
2. Open **Provisioning → Get started**, set **Provisioning Mode** to *Automatic*, and give:
   - **Tenant URL**: the SCIM address
   - **Secret Token**: the token
   Choose **Test Connection**, then **Save**.
3. Under **Mappings**:
   - *Provision Microsoft Entra ID Users*: keep `userPrincipalName` → `userName`, `mail` → `emails[type eq "work"].value`, `displayName`, `givenName`, `surname`, `objectId` → `externalId`, and `Switch([IsSoftDeleted]...)` → `active`. If people's user principal names are not their email addresses, map `mail` to `userName` instead.
   - *Provision Microsoft Entra ID Groups*: on, with `displayName` → `displayName` and `objectId` → `externalId`.
4. Under **Users and groups**, assign the groups that should have Taisclann, then set **Provisioning Status** to *On*. Entra ID syncs about every 40 minutes; **Provision on demand** pushes one person at once.
5. In Taisclann, map the groups by their display name (or their object ID) in the provider's group mapping.

If you use **app roles** for single sign-on, keep in mind that Entra ID provisions **groups**, not app role assignments: map the groups in Taisclann, or the same names in both.

### Okta

1. In the Okta admin console, open the Taisclann app (made as an OIDC web app for single sign-on) and, on **General → App Settings**, set **Provisioning** to *SCIM*. (For an OIDC app, Okta may ask you to make a separate SCIM app; that works the same way.)
2. On **Provisioning → Integration**:
   - **SCIM connector base URL**: the SCIM address
   - **Unique identifier field for users**: `userName`
   - **Supported provisioning actions**: *Push New Users*, *Push Profile Updates*, *Push Groups*
   - **Authentication Mode**: *HTTP Header*, with the token as the **Authorization** bearer token
   **Test Connector Configuration**, then **Save**.
3. On **Provisioning → To App**, enable *Create Users*, *Update User Attributes* and *Deactivate Users*.
4. Assign people or groups, and under **Push Groups** push the groups that give roles. Map their names in Taisclann.

### Keycloak

Keycloak does not provision by SCIM on its own. Add a SCIM client extension to the realm (several open-source ones exist), point it at the SCIM address with the token as a bearer token, and choose which users and groups to push.

### Other providers

Any provider that speaks SCIM 2.0 with a bearer token works: OneLogin, JumpCloud, Ping, Authentik and others. Taisclann supports what they send in practice:

| Endpoint | Supported |
| --- | --- |
| `GET /ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Discovery |
| `GET /Users`, `GET /Groups` | Lists, with `startIndex` and `count` (up to 500), and filters of the form `attribute eq "value"`: users by `userName`, `emails.value` (or `emails[type eq "work"].value`), `externalId`, `id` or `displayName`; groups by `displayName`, `externalId`, `id` or `members.value`. `excludedAttributes=members` for groups |
| `POST /Users`, `POST /Groups` | Create (`409` with `uniqueness` if it exists) |
| `GET`, `PUT`, `PATCH`, `DELETE /Users/{id}` and `/Groups/{id}` | Read, replace, patch and delete |
| `PATCH` | `add`, `replace` and `remove`, with a path (`active`, `displayName`, `name.givenName`, `emails[type eq "work"].value`, `members`, `members[value eq "…"]` and others) or with no path and an object of attributes. Booleans may be sent as `true` or `"True"` |
| Bulk, sorting, password changes | Not supported (passwords stay with the provider) |

Responses are `application/scim+json`, with `meta.version` as an ETag, and errors in the SCIM error format.

## Trying it by hand

```sh
TOKEN=tcscim_...
BASE=https://taisclann.example.org/scim/v2

curl -s -H "Authorization: Bearer $TOKEN" "$BASE/ServiceProviderConfig"

curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/scim+json" "$BASE/Users" -d '{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "userName": "pat@example.org",
  "name": {"givenName": "Pat", "familyName": "Example"},
  "emails": [{"value": "pat@example.org", "type": "work", "primary": true}],
  "active": true
}'

curl -s -H "Authorization: Bearer $TOKEN" "$BASE/Users?filter=userName%20eq%20%22pat@example.org%22"

curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/scim+json" "$BASE/Users/<id>" -d '{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [{"op": "replace", "path": "active", "value": false}]
}'
```

## Administration API

| Method | Path | What |
| --- | --- | --- |
| GET | `/api/identity-providers/{id}/scim` | Whether SCIM is on, the SCIM address, when the token was made and last used, and how many accounts and groups are provisioned |
| POST | `/api/identity-providers/{id}/scim/token` | Turns SCIM on, or replaces the token; the answer holds the token, once |
| DELETE | `/api/identity-providers/{id}/scim` | Turns SCIM off |

All need settings:manage. Deleting an identity provider also removes its SCIM token and groups.
