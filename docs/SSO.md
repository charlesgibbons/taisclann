# Single sign-on

Taisclann signs people in through your identity providers with **OpenID Connect**: Microsoft Entra ID, Okta, Google Workspace, Keycloak or any other OpenID Connect provider. You can have several side by side, each with its own button on the sign-in page. For each provider you choose:

- which of its **groups** (or app roles) give which Taisclann **roles**;
- whether **multi-factor sign-in** is required;
- whether **accounts are created** the first time someone signs in, or must be added (or provisioned by SCIM) first.

You can then **turn passwords off**, so everyone signs in through a provider, keeping one emergency administrator.

To have the provider create and remove accounts too, so leavers lose access as soon as they are disabled, add **SCIM provisioning**: see [SCIM.md](SCIM.md).

## Adding a provider

1. In Taisclann, open **Administration → Sign-in & identity** (settings:manage) and choose **Add identity provider**. Pick a starting point (Microsoft Entra ID, Okta, Google Workspace or Keycloak) to fill in the usual issuer pattern and groups claim.
2. Copy the **redirect URL** the form shows: `https://<your Taisclann>/api/auth/oidc/callback`. Register it with the provider (the steps for each are below).
3. Give the provider's **issuer** and the **client ID** and **client secret** the provider gave you. **Test** reads the provider's discovery document to check the issuer. The issuer must use `https://` (plain `http://` only for `localhost`).
4. Set the name on the sign-in button, multi-factor sign-in, the group mapping and who can sign in (below), and **Save**.

The client secret is encrypted with the rest of the database and is never shown again; leave it empty when editing to keep it. A provider can be hidden from the sign-in page without deleting it (**Show on the sign-in page**).

Taisclann uses the authorization code flow with PKCE, checks the ID token's signature, issuer, audience, expiry and nonce, and binds each sign-in to the browser that started it.

## Who can sign in

| Setting | What it does |
| --- | --- |
| **Create an account the first time someone signs in** | On: anyone the provider lets through gets an account, with roles from the mapping (or the default role). Off: only people who already have a single sign-on account in Taisclann can sign in. |
| **Default role** | The role for people in no mapped group, and for new accounts when nothing is mapped. Viewer unless you change it. |
| **People in none of these groups** | *Get the default role*, or *Are refused*. Refusing keeps the people a provider lets through to those in the groups you mapped. |

**Adding people yourself.** Under **Administration → Users**, add a person with *single sign-on* and choose the provider they sign in with (or *any*). The first time they sign in, their account is linked to the provider's identity for them, matched by their verified email address. After that, the link is by the provider's subject identifier, so a change of email at the provider does not lock them out. Password accounts are never linked by email, so a provider cannot be used to take over one (the "nOAuth" problem).

The same subject at two providers is two different people: each provider's identities are its own.

## Roles from groups

Map a provider's groups to Taisclann roles, for example:

| Group at the provider | Roles in Taisclann |
| --- | --- |
| `Taisclann Admins` | Administrator |
| `Enterprise Architecture` | Architect |
| `IT Service Desk` | Editor |
| `Internal Audit` | Auditor |

- **Claim with the groups or roles** says which ID token claim to read: `groups` for most providers, `roles` for Entra ID app roles. A claim sent as one string rather than a list works too.
- Someone in several mapped groups gets all their roles.
- **Update roles at every sign-in**: on, roles follow the provider each time someone signs in, so moving someone between groups at the provider changes their access at their next sign-in. Off, roles are set only when the account is created and then managed in Taisclann.
- **The last administrator always keeps their role.** If the provider's groups would leave Taisclann with no active administrator, that change is not made, and it is logged.
- Every change of roles from the provider is in the audit log, with the groups that caused it.

With no mapping, roles are set in Taisclann (**Administration → Users**), and new accounts get the default role.

With **SCIM** on, the groups the provider provisions decide the roles of the accounts it provisions, through the same mapping, as soon as they change rather than at the next sign-in. Signing in then leaves those roles alone, even if the ID token carries no groups ([SCIM.md](SCIM.md)).

## Multi-factor sign-in

With **Require it** on, Taisclann refuses a sign-in unless the provider's ID token says more than one factor was used:

- **amr values that count**: the authentication methods (the `amr` claim) that mean multi-factor, `mfa` by default. Okta and Keycloak can send `mfa`, `otp`, `hwk` and others.
- **Or acr values**: an authentication context (the `acr` claim). These are also asked of the provider as `acr_values`, so a provider that supports step-up prompts for the second factor.

Someone refused for this sees a message saying their sign-in needs multi-factor authentication. Not every provider says how someone signed in: Microsoft Entra ID's v2 tokens and Google carry no `amr`. For those, leave the check off and require multi-factor sign-in at the provider (Entra ID Conditional Access, Google 2-Step Verification enforcement).

## Turning passwords off

Under **Passwords**, **Turn passwords off** makes single sign-on the only way in, except for one **emergency administrator**: an active administrator with a password, for when the providers cannot be reached. Keep that password somewhere safe, such as a sealed envelope or a vault; every emergency sign-in is in the audit log.

- Everyone else signed in with a password is signed out when you save.
- Taisclann will not turn passwords off until an administrator has signed in through an enabled provider, and will not let you remove or turn off the last provider administrators sign in with.
- API tokens are not affected.
- Password accounts, and the emergency administrator, use two-step sign-in instead ([TWO_STEP_SIGN_IN.md](TWO_STEP_SIGN_IN.md)). When passwords are off, the emergency administrator must set it up.
- If no one can sign in at all, run `taisclann allow-passwords` on the server (with Docker Compose: `docker compose run --rm taisclann allow-passwords`; it is audited) to turn passwords back on.

## Setting up each provider

### Microsoft Entra ID

1. In the Entra admin centre, open **App registrations → New registration**. Name it *Taisclann*, choose *single tenant*, and add the redirect URL with the platform **Web**.
2. Under **Certificates & secrets**, make a client secret. Note it and the **Application (client) ID** and **Directory (tenant) ID**.
3. In Taisclann, use the *Microsoft Entra ID* starting point. The issuer is `https://login.microsoftonline.com/<tenant-id>/v2.0`: use your tenant's ID, never `common` or `organizations`, so only your tenant's people can sign in.
4. **Roles:** under **App roles**, create roles such as `Taisclann.Admin`, `Taisclann.Architect` and `Taisclann.Viewer`. Under **Enterprise applications → Taisclann → Users and groups**, assign your groups to them. In Taisclann, set the claim to `roles` and map those values. App roles are better than the `groups` claim, which carries group object IDs and is left out of the token for people in many groups.
5. **Multi-factor:** require it with a Conditional Access policy on the Taisclann app, and leave Taisclann's check off (Entra ID v2 tokens carry no `amr`).
6. To let only assigned people in, set **Assignment required** on the enterprise application.

For SCIM with Entra ID, see [SCIM.md](SCIM.md#microsoft-entra-id).

### Okta

1. In the Okta admin console, **Applications → Create App Integration**: *OIDC*, *Web Application*. Add the redirect URL as a sign-in redirect URI, and choose who is assigned.
2. Note the **client ID** and **client secret**. The issuer is your Okta org's address, `https://<your-org>.okta.com` (or a custom authorization server's issuer).
3. **Groups:** on the app's **Sign On** tab, under *OpenID Connect ID Token*, set a **Groups claim**: name `groups`, filter for example *Starts with* `Taisclann`. Map those group names in Taisclann.
4. **Multi-factor:** Okta sends `amr`, so Taisclann's check works. Require it in an Okta authentication policy for the app as well.

### Google Workspace

1. In the Google Cloud console, **APIs & Services → Credentials → Create credentials → OAuth client ID**: *Web application*, with the redirect URL. On the consent screen, choose *Internal* so only your Workspace's people can sign in.
2. The issuer is `https://accounts.google.com`.
3. Google's ID tokens carry no groups and no `amr`: leave the mapping empty and set roles in Taisclann, and enforce 2-Step Verification in the Google Admin console.

### Keycloak

1. In the realm, **Clients → Create client**: *OpenID Connect*, client authentication on, standard flow on, with the redirect URL as a valid redirect URI. Note the client secret from **Credentials**.
2. The issuer is `https://<host>/realms/<realm>`.
3. **Groups:** under the client's dedicated scope, add a **Group Membership** mapper with the token claim name `groups` and *Full group path* off, and map the group names in Taisclann.
4. **Multi-factor:** set Taisclann's acr values to the level your realm's step-up flow uses, so Keycloak prompts for the second factor.

### Any other OpenID Connect provider

Anything that publishes `/.well-known/openid-configuration` and supports the authorization code flow works. Find which claim carries groups and whether it sends `amr` or `acr`.

## Setting a provider in the environment

A provider can also be set with environment variables, for an installation configured entirely as code. It appears on the page as *from environment*: its issuer and client come from the environment, and its group mapping, multi-factor rule and other settings are still set in the app. See [CONFIGURATION.md](CONFIGURATION.md#single-sign-on-oidc) for the variables (`TAISCLANN_OIDC_ISSUER`, `TAISCLANN_OIDC_CLIENT_ID`, `TAISCLANN_OIDC_CLIENT_SECRET_FILE` and the others).

## Leavers

When someone leaves, disable them at the identity provider. That stops them signing in to Taisclann again. Without SCIM, though, their Taisclann account stays active, with any sessions still open (sessions expire after the idle and absolute timeouts in [CONFIGURATION.md](CONFIGURATION.md)) and any API tokens they made, until an administrator disables or deletes the account under **Administration → Users**, which ends their sessions and revokes their tokens at once.

With **SCIM provisioning** on, disabling them at the provider does all of that straight away: see [SCIM.md](SCIM.md).

## Troubleshooting

The sign-in page explains each refusal, and the audit log records each failed sign-in with its reason:

| Message (`error=` in the address) | What to check |
| --- | --- |
| `not_registered` | The account does not exist and the provider does not create accounts: add the person under Users, provision them by SCIM, or turn on *Create an account the first time someone signs in*. Or the provider did not send a verified email address to link a pre-created account. |
| `no_role` | The person is in none of the mapped groups and the provider refuses people in no mapped group. Check the groups claim name and the group names (case does not matter; spelling does). |
| `mfa_required` | The ID token had no `amr` or `acr` value that counts. Check the provider sends them (see above), or leave the check off and require multi-factor sign-in at the provider. |
| `account_disabled` | The Taisclann account is disabled, by an administrator or by SCIM. |
| `sso_state_mismatch` | The sign-in was started in another browser or tab, or took too long. Start again. |
| `sso_failed`, `sso_refused`, `sso_unavailable` | The provider refused or failed, or the provider was turned off in Taisclann. The server log has the provider's error. |
