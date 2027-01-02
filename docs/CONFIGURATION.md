# Configuration

Taisclann is configured with environment variables. Any variable can instead be read from a file by adding `_FILE` to its name (for example `TAISCLANN_DB_KEY_FILE=/run/secrets/db_key`). Use the file form for secrets.

| Variable | Default | Meaning |
|---|---|---|
| `TAISCLANN_DB_KEY` / `_FILE` | *(required)* | Database encryption key: 32–256 characters of base64 or hex. Generate one with `make key` or `taisclann gen-key`. |
| `TAISCLANN_DATA_DIR` | `/data` in the image | Where the encrypted database and the self-signed certificate live. |
| `TAISCLANN_PUBLIC_URL` | `https://localhost:8443` | The address users type. Used for cookies, OIDC redirects and the origin check. |
| `TAISCLANN_ADDR` | `:8443` | Listen address. |
| `TAISCLANN_TLS_MODE` | `self-signed` | `files` (your certificate), `self-signed` (evaluation) or `proxy` (plain HTTP behind a TLS-terminating proxy). |
| `TAISCLANN_TLS_CERT` / `TAISCLANN_TLS_KEY` | | PEM files for `TLS_MODE=files`. |
| `TAISCLANN_TRUST_PROXY_HEADERS` | `false` | Trust `X-Forwarded-For` for client addresses (only behind your own proxy). |
| `TAISCLANN_SETUP_TOKEN` / `_FILE` | | If set, the first-run wizard asks for this token, so nobody else who can reach a fresh server can claim the administrator account. Recommended whenever the port is reachable beyond your own machine. |
| `TAISCLANN_TOKEN_MAX_DAYS` | `365` | Longest lifetime allowed for an API token. |
| `TAISCLANN_COLLECTOR_PIN` | | With `TLS_MODE=proxy`: the pin of the proxy's certificate (`sha256-` and the base64url SHA-256 of its public key), put into collector join codes. Without it, collectors must trust the proxy's certificate another way. |
| `TAISCLANN_SESSION_TTL` | `12h` | Absolute session lifetime. |
| `TAISCLANN_SESSION_IDLE` | `1h` | Idle timeout. |
| `TAISCLANN_STORE` | `duckdb` | `memory` keeps data in RAM only, for tests and demos. |
| `TAISCLANN_STATIC_DIR` | `/opt/taisclann/web` in the image | Built web app to serve. |
| `TAISCLANN_DUCKDB_EXTENSION_DIR` | `/opt/taisclann/duckdb-extensions` | DuckDB extensions installed at build time. |
| `TAISCLANN_KEY_PROVIDER` | `env` | Where the database key comes from: `env` (`TAISCLANN_DB_KEY` itself), or a key service that unwraps a wrapped key: `file`, `vault` or `aws-kms`. See [SAAS.md](SAAS.md#keys-envelope-encryption-and-crypto-shredding). |
| `TAISCLANN_KEY_REF` | | With a key service: the key-encryption key (a Vault Transit key name, a KMS key ARN). |
| `TAISCLANN_DB_KEY_WRAPPED` / `_FILE` | | With a key service: the database key wrapped by it (`taisclann key wrap`). |
| `TAISCLANN_TENANT_ID` | | When run as a service, one instance per customer: the customer's ID. Tokens, collectors and probes are then bound to it ([SAAS.md](SAAS.md)). |
| `TAISCLANN_FEED_MIRROR` | | Read the public security feeds from this mirror (the control plane's) instead of their sources. |
| `TAISCLANN_MODULES_OFF` | | Optional components to turn off, comma-separated: `discovery`, `connections`, `collectors`, `agents`, `deployments`, `intel`, `transfer`, `packs`, `webhooks`, `mcp` ([SAAS.md](SAAS.md#modules)). |
| `TAISCLANN_WEBHOOK_ALLOW_HTTP` | `false` | Let webhooks use plain `http://` addresses, for test systems only. |
| `TAISCLANN_FIELD_KEY` / `_FILE` | | The key sensitive attributes are encrypted with, kept apart from the database. Without it, a key made at first start is kept inside the encrypted database. See [DATA_PROTECTION.md](DATA_PROTECTION.md#sensitive-attributes). |
| `TAISCLANN_BACKUP_DIR` | | Turns scheduled backups on: the folder to write them to ([DATA_PROTECTION.md](DATA_PROTECTION.md#backups)). |
| `TAISCLANN_BACKUP_KEY` / `_FILE` | | The key backups are encrypted with (required with `TAISCLANN_BACKUP_DIR`; make one with `taisclann gen-key`). |
| `TAISCLANN_BACKUP_EVERY_HOURS` | `24` | How often to back up. |
| `TAISCLANN_BACKUP_KEEP_DAYS` | `14` | How long to keep backups; the newest is always kept. |

## Single sign-on (OIDC)

The full guide, with set-up for Entra ID, Okta, Google and Keycloak, group mapping, multi-factor sign-in and turning passwords off, is [SSO.md](SSO.md). SCIM provisioning is in [SCIM.md](SCIM.md).

Since 0.2.2, identity providers are added and managed in the app, under **Administration → Sign-in & identity**: any number of OpenID Connect providers (Entra ID, Okta, Google, Keycloak and others), each with a mapping of its groups to roles, an optional multi-factor requirement, and whether accounts are created at first sign-in. The same page turns passwords off. The redirect URI to register with each provider is `<PUBLIC_URL>/api/auth/oidc/callback`.

The environment variables below still work: they set up one provider (shown as "from environment"), whose issuer and client stay here while its mapping and rules are set in the app.

| Variable | Default | Meaning |
|---|---|---|
| `TAISCLANN_OIDC_ISSUER` | | Issuer URL, e.g. `https://login.microsoftonline.com/<tenant>/v2.0` |
| `TAISCLANN_OIDC_CLIENT_ID` | | Application (client) ID |
| `TAISCLANN_OIDC_CLIENT_SECRET` / `_FILE` | | Client secret (confidential client). Leave unset for a public client with PKCE only. |
| `TAISCLANN_OIDC_REDIRECT_URL` | `<PUBLIC_URL>/api/auth/oidc/callback` | Register this redirect URI at your provider. |
| `TAISCLANN_OIDC_SCOPES` | `openid profile email` | |
| `TAISCLANN_OIDC_AUTO_PROVISION` | `false` | Create unknown users on first sign-in. |
| `TAISCLANN_OIDC_DEFAULT_ROLE` | `viewer` | Role for auto-provisioned users. |
| `TAISCLANN_OIDC_DISPLAY_NAME` | `single sign-on` | Button text: "Sign in with …" |

### Microsoft Entra ID example

1. In Entra ID, open **App registrations → New registration**. Use the redirect URI `https://taisclann.example.org/api/auth/oidc/callback` (platform: Web).
2. Under **Certificates & secrets**, create a client secret and save it to `secrets/oidc_client_secret`.
3. Set:

```sh
TAISCLANN_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
TAISCLANN_OIDC_CLIENT_ID=<application-id>
TAISCLANN_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
TAISCLANN_OIDC_DISPLAY_NAME="Microsoft"
```

Use the tenant-specific issuer, not `/common` or `/organizations`, so only your tenant's users can sign in. Then add the secret to `docker-compose.yml` in the same way as `taisclann_db_key`. Enforce MFA with Conditional Access.

To map Entra ID to roles, define **app roles** on the app registration (for example `Taisclann.Admin`, `Taisclann.Architect`), assign groups to them under **Enterprise applications → Users and groups**, and map those values in Taisclann with the claim `roles`. App roles are better than the `groups` claim, which carries group object IDs and is left out for people in many groups.

## Collectors

The `taisclann-collector` binary reads these when it runs as an agent or standalone:

| Variable | Default | Meaning |
|---|---|---|
| `TAISCLANN_DATA_DIR` | `/data` | Where a joined agent keeps its identity and keys (owner-only). Use a volume. |
| `TAISCLANN_JOIN_CODE` / `_FILE` | | The join code, instead of typing it when asked. |
| `TAISCLANN_CA_FILE` | | A CA certificate to trust, when the join code has no pin or for standalone mode. |
| `TAISCLANN_COLLECTOR_CONFIG` | `/etc/taisclann/collector.yaml` | Standalone mode's configuration file. |
