# Security

Taisclann holds a detailed map of an organisation's systems, which is exactly what an attacker would want. This document explains how it protects that data, what you are responsible for as an operator, and the current limitations.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting (Security tab → *Report a vulnerability*) on this repository. We aim to acknowledge reports within five working days and will credit reporters who wish to be named.

## Data at rest

- All data lives in one DuckDB database file encrypted with **AES-256-GCM** (DuckDB database encryption, available since DuckDB 1.4). Encryption covers the main file, its write-ahead log and temporary files. GCM is authenticated, so tampering is detected. Taisclann uses DuckDB 2.0 (a long-term support release) from 0.5.5.
- **Sensitive attributes** can be encrypted a second time under a field key, and are shown only to people with the `sensitive:read` permission. **Backups** are encrypted with a key of their own and checked after they are written. The database key can be rotated (`taisclann key rotate`). See [docs/DATA_PROTECTION.md](docs/DATA_PROTECTION.md).
- The database is always encrypted. There is no unencrypted mode for real data. The in-memory store (`TAISCLANN_STORE=memory`) writes nothing to disk and exists only for tests and demos.
- Writes use OpenSSL from DuckDB's `httpfs` extension, which is installed into the image at build time. Taisclann refuses to start if it cannot load it. It never uses DuckDB's insecure fallback.
- The key comes from `TAISCLANN_DB_KEY_FILE` (preferred) or `TAISCLANN_DB_KEY`. It is held only in process memory, cleared from the configuration after opening, never logged, and redacted from error messages.
- Passwords are stored as PBKDF2-HMAC-SHA256 hashes with 600,000 iterations and a random salt (OWASP guidance; Go standard library). Session tokens are stored only as SHA-256 hashes.
- The audit log records which fields changed, not their values, so it does not duplicate sensitive data.

**Caveat:** DuckDB's own documentation notes that its encryption has not yet been validated against NIST requirements. If you need FIPS 140-3 validated encryption at rest, also place the data volume on validated, encrypted storage (for example LUKS with a validated module, or an encrypted cloud volume).

## Keys held by a key service

Instead of the database key itself, an instance can be given the key wrapped by Vault Transit or AWS KMS, and asks the service to unwrap it at start-up (`TAISCLANN_KEY_PROVIDER`). The key then never sits in configuration or on disk unwrapped, access to it can be revoked at the service, and destroying the key-encryption key makes the database and its backups unreadable for good. With AWS KMS the key is bound to the encryption context `taisclann=database`.

## Many customers

Run as a service, every customer has an instance of their own, with its own database, key-encryption key, network and (on Kubernetes) namespace, and the network policy keeps instances from reaching each other. Tokens, collectors and probes are bound to their customer's tenant ID and refused by any other instance. See [docs/SAAS.md](docs/SAAS.md).

## Data in transit

- Taisclann serves HTTPS only: TLS 1.2 or later, forward-secret AEAD cipher suites, and hybrid post-quantum key exchange (X25519MLKEM768) where the client supports it.
- `TLS_MODE=self-signed` generates a certificate for evaluation. Use `TLS_MODE=files` with a trusted certificate in production.
- `TLS_MODE=proxy` serves plain HTTP for a TLS-terminating reverse proxy. Use it only on a private network segment.
- HSTS (with a real certificate: never with the self-signed one, so browsers still let you past its warning), a strict Content Security Policy (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, `no-referrer` and cross-origin isolation headers are sent on every response. API responses are `no-store`.
- OIDC endpoints must be HTTPS.

## Authentication and sessions

- Local accounts need passwords of at least 12 characters (NIST SP 800-63B: length over composition rules). Failed sign-ins are limited per account (10 per 15 minutes) and per address (100 per 15 minutes). Error messages do not reveal whether an account exists, and responses take the same time either way.
- OIDC sign-in uses the authorisation code flow with PKCE (S256), `state` bound to the browser by a cookie, and `nonce`. ID tokens are verified against the provider's published keys (RSA ≥ 2048 bits, RS/PS/ES algorithms). Issuer, audience, authorised party, expiry, issued-at and nonce are all checked. `alg: none` and HMAC tokens are rejected.
- Several identity providers can be used at once (**Administration → Sign-in & identity**), each with its own sign-in button. A sign-in started with one provider can only be finished with it: the provider is recorded with the `state` and checked at the callback. An account is linked to one provider's subject, so the same subject at another provider is a different person. Client secrets are stored in the encrypted database and never returned by the API.
- OIDC users must already exist, unless a provider is set to create accounts at first sign-in. Only accounts an administrator pre-created for single sign-on (for that provider, or for any) are linked by email on first sign-in, and only if the email is verified. Password accounts are never linked by email, which blocks "nOAuth"-style takeovers where a provider lets users assert an email they do not own. Use a tenant-specific issuer.
- **Multi-factor sign-in** can be required per provider: Taisclann then refuses a sign-in unless the ID token's `amr` claim has an accepted value (`mfa` by default) or its `acr` matches one of the provider's ACR values, which are also requested with `acr_values`. Microsoft Entra ID v2.0 tokens carry no `amr`, so there, require MFA with Conditional Access instead.
- **Two-step sign-in for password accounts:** an authenticator app (TOTP, RFC 6238), passkeys and security keys (WebAuthn), and one-use recovery codes kept as hashes. The app's secret is encrypted again with the field key. Administrators can be made to use it, and the emergency administrator always does when passwords are off. A second step is checked against a five-minute challenge; no session exists until both steps are done ([docs/TWO_STEP_SIGN_IN.md](docs/TWO_STEP_SIGN_IN.md)).
- **Roles from groups**: a provider's groups (or app roles) can be mapped to Taisclann roles, at account creation or at every sign-in; people in no mapped group get the default role or are refused. Role changes made this way are audited, and never remove the last active administrator's role.
- **Passwords can be turned off** (single sign-on only), except for one emergency administrator with a password. Turning them off needs an administrator who has already signed in with an enabled provider, signs out everyone else who signed in with a password, and stops the last such provider being removed or turned off. Emergency sign-ins are marked in the session and the audit log. If no one can sign in, `taisclann allow-passwords` on the host turns passwords back on, audited.
- The first-run set-up wizard is open until the first administrator exists. Complete it straight away, keep the port on loopback (the default) until then, or set `TAISCLANN_SETUP_TOKEN`.
- Sessions use a random 256-bit token in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie, with an absolute lifetime (default 12 hours) and an idle timeout (default 1 hour).
- Disabling a user, deleting a user or resetting their password ends all their sessions immediately. Changing your own password ends your other sessions.
- Cross-site request forgery is blocked three ways: `SameSite=Strict` cookies, an `Origin` check, and a per-session token that every state-changing request must send in `X-CSRF-Token`.

Account recovery has no email or web route, so it cannot be abused remotely. An administrator resets another user's password in the app. If nobody can sign in, `taisclann reset-password <email>` sets a random password from the command line; it needs a shell on the host and the database key, and is audited. See the README.

## API tokens and collectors

- API tokens are 256-bit random values with a `tc_` prefix, shown once and stored only as SHA-256 hashes.
- A token's permissions are the scopes chosen at creation, limited to whatever its owner holds at the time of each request. No token can hold every permission (`*`).
- Every token expires (default 90 days; `TAISCLANN_TOKEN_MAX_DAYS` caps it, default 365). Tokens can be limited to network ranges and revoked instantly, and they are revoked automatically when their owner is disabled or deleted.
- Repeated invalid tokens from one address are rate-limited. Token use is audited with the token's name, and last-used time and address are recorded.
- Discovery collectors run in separate containers with read-only credentials to their sources, and only connect out. A compromised collector can submit items for review for its own connections, but cannot read or change the register.

## Collectors and connection secrets

- A collector joins with a one-time join code that expires after an hour. Taisclann stores only its SHA-256 hash, and failed attempts are rate-limited per address.
- The code carries a pin of Taisclann's certificate's public key. The collector checks it before sending anything, so a self-signed certificate is trusted safely and a man in the middle is refused.
- The collector generates an Ed25519 key to sign in and a P-256 key for secrets; the private keys never leave its data volume. It signs a fresh server challenge to get a 15-minute access token limited to its own connections: it cannot read the register, and cannot send items for another collector's connections.
- Secrets typed into the set-up wizard are encrypted in the browser to the collector's key (ECIES on P-256, HKDF-SHA256, AES-256-GCM), bound to the connection and field. Taisclann, its database and backups hold only ciphertext. Connection pages show only which secrets are set.
- Disabling a collector revokes its access at once. Joins, connection changes (field names, never values) and manual runs are audited.
- Adapters use read-only access: Steampipe queries run in read-only transactions with a timeout; the REST adapter allows only GET and POST, refuses to follow pagination to another host and requires HTTPS unless explicitly allowed for a test system.
- Standalone collectors read secrets from files. Keep them apart from Taisclann's own `secrets/` folder, which holds the database key.

## Probes

- A probe enrols with an enrolment key's code. The key expires (at most a year), can be limited to a number of hosts and revoked, and Taisclann stores only its secret's SHA-256 hash. Failed enrolments and sign-ins are rate-limited per address.
- Each host makes its own Ed25519 key and signs a fresh challenge for a 15-minute token. The token can only send items whose keys start with its own host's ID, to its key's source, and cannot read anything. Its reports go through the review queue like any other source.
- The probe and its installer are served without sign-in (they hold no secret), rate-limited per address; the installer and the probe pin Taisclann's certificate when it is self-signed.
- The probe only reads, opens no port, and sends no user names, file contents, command lines or environment variables. See [docs/PROBE.md](docs/PROBE.md).
- Probe updates are signed with an Ed25519 key Taisclann keeps in its encrypted database; probes refuse a build whose signature or SHA-256 does not match. A compromised Taisclann could still sign a build, so protect it as an administrative system, and hold groups whose servers matter most.
- SSH deployment credentials are sealed in the browser to the collector that uses them and never stored in clear by Taisclann; the collector drops them when the job ends. Each deployment uses a one-day enrolment key limited to its servers, revoked when it finishes. SSH host keys are recorded and a changed key is refused. WinRM deployment is a script an administrator runs with their own sign-in, so Taisclann holds no Windows credentials.

## Authorisation

- Every API endpoint checks a named permission on the server. The interface hides what you cannot do, but it is not the enforcement point.
- The last active administrator cannot be demoted, disabled or deleted, and the Administrator role always keeps all permissions.
- Exports are permission-controlled and audited. Exported files are not encrypted, so handle them as sensitive.
- CSV exports guard against spreadsheet formula injection.

## Application hardening

- The data layer never runs user-supplied SQL. Values are bound parameters, and collection and field names are checked against strict patterns. DuckDB extension auto-install and auto-load are switched off after start-up.
- Request bodies are size-limited, and JSON with trailing data is rejected.
- The container runs as a non-root user with a read-only root filesystem, no Linux capabilities and `no-new-privileges`. The default compose file publishes the port on loopback only.
- Dependencies are kept few: besides the standard library, the Go API uses the DuckDB driver, a YAML parser, `go-webauthn` for passkeys and `rsc.io/qr` for the authenticator app's QR code. CI runs `govulncheck` and `npm audit`.

## Operator responsibilities

1. **Protect and back up the encryption key** separately from data backups. Losing it means losing the data.
2. Use a trusted TLS certificate and set `TAISCLANN_PUBLIC_URL` correctly.
3. Prefer single sign-on, with multi-factor sign-in required at the provider and, where its tokens say so, by Taisclann too; then turn passwords off, keeping the emergency administrator's password somewhere safe. Where people sign in with passwords, require two-step sign-in for administrators ([docs/TWO_STEP_SIGN_IN.md](docs/TWO_STEP_SIGN_IN.md)).
4. Restrict network access to the service (VPN, private network or zero-trust proxy).
5. Review the audit log, and remove access for leavers. Single sign-on stops a leaver signing in once the provider disables them, but without SCIM their Taisclann account and any API tokens they made remain until removed. Turn on SCIM provisioning for the provider ([docs/SCIM.md](docs/SCIM.md)) so that disabling someone there disables their account, ends their sessions and revokes their tokens at once.
6. Keep the image up to date.

## Security checks

The security checks are off until an administrator turns them on. When on, Taisclann connects to port 443 of public DNS names, looks up CNAME targets, and sends package names and versions from Debian, Ubuntu and Alpine servers to api.osv.dev. Trivy and Nuclei never run inside Taisclann: the optional scanner runs them in its own locked-down container and sends results with an API token limited to `ingest:write` and `inventory:read` ([docs/SECURITY_CHECKS.md](docs/SECURITY_CHECKS.md)).

## Outside security data

The security data feeds (endoflife.date, CISA KEV and the NVD) are off until an administrator turns them on. When on, the Taisclann server fetches them over HTTPS; what each sends out is listed in [docs/SECURITY_DATA.md](docs/SECURITY_DATA.md). Mirror addresses must be HTTPS. The NVD API key is stored in the encrypted database and never returned. With **No internet access** ticked, nothing is fetched.

## Known limitations (tracked on the roadmap)

- Single node. DuckDB allows one writing process, so run one container per database.
- Collector keys are kept in the collector's data volume, not in a hardware module. Protect that volume, or re-join the collector if a host is compromised.
