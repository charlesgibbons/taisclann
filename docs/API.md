# API

The JSON API is what the web app uses. All endpoints except the public ones need a session cookie. State-changing requests also need the `X-CSRF-Token` header, whose value comes from `GET /api/auth/me`. The permission each endpoint needs is shown in brackets.

The whole API is described in OpenAPI 3.1 at **`/api/openapi.yaml`** (no sign-in needed; the file is [backend/internal/api/openapi.yaml](../backend/internal/api/openapi.yaml)). Each operation's `x-permission` names the permission it needs. CI checks that it describes every route the server has, and that it is valid OpenAPI. Point a client generator, Postman or an API gateway at it. The tables below are a shorter guide.

## Public

| Method | Path | |
|---|---|---|
| GET | `/api/health` | Liveness |
| GET | `/api/auth/config` | Whether setup is needed, organisation name, whether OIDC is enabled |
| POST | `/api/setup` | First administrator and organisation (only while no users exist) |
| POST | `/api/auth/login` | `{email, password}`. With two-step sign-in set up, answers `{mfaRequired, challenge, methods}` instead of a session |
| POST | `/api/auth/login/mfa` | `{challenge, code}`, `{challenge, recoveryCode}` or `{challenge, passkey}` |
| POST | `/api/auth/login/passkey` | `{challenge}`: WebAuthn options for signing in with a passkey |
| GET | `/api/openapi.yaml` | This API, in OpenAPI 3.1 |
| GET | `/api/auth/oidc/login?provider={id}`, `/api/auth/oidc/callback` | OIDC sign-in with one identity provider (`/api/auth/config` lists them) |

## API tokens

Programs authenticate with `Authorization: Bearer tc_…`. A token's permissions are the scopes chosen when it was created, limited to what its owner holds. Token requests need no CSRF header, and a request may not carry both a token and a session cookie.

## Signed in

| Method | Path | Permission |
|---|---|---|
| GET | `/api/auth/me` | Current user, permissions, CSRF token |
| POST | `/api/auth/logout` | |
| POST | `/api/auth/password` | `{currentPassword, newPassword}` |
| GET | `/api/auth/mfa` | Your two-step sign-in ([TWO_STEP_SIGN_IN.md](TWO_STEP_SIGN_IN.md)) |
| POST | `/api/auth/mfa/totp`, `/api/auth/mfa/totp/confirm` `{code}`, `/api/auth/mfa/totp/remove` `{password}` | Authenticator app |
| POST | `/api/auth/mfa/passkeys`, `/api/auth/mfa/passkeys/finish` `{name, credential}`, `/api/auth/mfa/passkeys/{id}/remove` `{password}` | Passkeys |
| POST | `/api/auth/mfa/recovery-codes` `{password}` | New recovery codes |
| POST | `/api/users/{id}/mfa/reset` | users:manage |
| GET | `/api/metamodel` | inventory:read |
| PUT/DELETE | `/api/metamodel/types/{key}` | metamodel:manage |
| PUT | `/api/metamodel/relations/{key}` | metamodel:manage |
| GET | `/api/fs/{type}?q=&f.<field>=&sort=[-]field&limit=&offset=` | inventory:read |
| POST | `/api/fs/{type}` `{data}` | inventory:write |
| GET | `/api/fs/{type}/{id}` (document and its relations) | inventory:read |
| PUT | `/api/fs/{type}/{id}` `{data, version}` | inventory:write |
| DELETE | `/api/fs/{type}/{id}` (also removes its relations) | inventory:delete |
| GET | `/api/fs/{type}/{id}/history` | inventory:read |
| POST | `/api/relations` `{fromType, from, toType, to, type, description}` | inventory:write |
| DELETE | `/api/relations/{id}` | inventory:write |
| GET | `/api/search?q=&type=` | inventory:read |
| GET | `/api/organisation/tree` (organisations, their parents and levels, applications used and owned) | inventory:read |
| GET | `/api/packs` (starter packs and whether each is installed) | settings:manage |
| GET | `/api/packs/{key}` (preview: records, levels, fields to add, names already here) | settings:manage |
| POST | `/api/packs/{key}/install` | settings:manage, metamodel:manage, inventory:write |
| GET | `/api/packs/{key}/removal?everything=` (what removing would delete and keep) | settings:manage |
| POST | `/api/packs/{key}/remove` `{everything}` | settings:manage, metamodel:manage, inventory:delete |
| GET | `/api/stats` | inventory:read |
| GET | `/api/graph?root=type/id&depth=&direction=both\|out\|in&types=&relations=` | inventory:read |
| POST | `/api/naming/suggest` `{environmentId, app, role, site}` | inventory:read |
| GET | `/api/reports/capabilities` (capability tree with supporting applications) | inventory:read |
| GET | `/api/reports/app-org?kind=&rollup=true` | inventory:read |
| GET | `/api/reports/roadmap?types=application,server&from=&to=` | inventory:read |
| GET | `/api/reports/tech-risk?from=&to=` | inventory:read |
| GET | `/api/findings?impact=true` (with `impact=true`, each finding with what depends on its record and a stake score, ranked by stake) | findings:read |
| GET | `/api/intent/{type}/{id}` (what depends on a record, up to capabilities and organisations, and what it needs: see [INTENT_GRAPH.md](INTENT_GRAPH.md)) | inventory:read |
| GET, POST | `/api/webhooks`; PUT, DELETE `/api/webhooks/{id}`; POST `/api/webhooks/{id}/test`; GET `/api/webhooks/{id}/deliveries`; POST `/api/webhooks/{id}/deliveries/{delivery}/resend` ([WEBHOOKS.md](WEBHOOKS.md), [INTEGRATIONS.md](INTEGRATIONS.md)) | settings:manage |
| GET, POST | `/api/alert-sources`; PUT, DELETE `/api/alert-sources/{id}`; POST `/api/alerts/{id}/resolve` ([INTEGRATIONS.md](INTEGRATIONS.md#alerts-in)) | settings:manage |
| POST | `/api/alert-in/{secret}`: an alert from an alert source (its secret address is its authority) | none |
| POST | `/api/alerts`: an alert, matched to a record and kept as a finding | ingest:write |
| GET | `/api/alerts`: recent alerts, matched or not | findings:read |
| GET | `/api/export/splunk-assets.csv`: the Splunk Enterprise Security asset lookup | export:run |
| GET | `/api/ask` (the questions this user may ask, and the finding rules) | inventory:read |
| POST | `/api/ask/{question}` (impact, depends_on, explain, who_owns, findings, organisation, estate_query: the MCP tools' arguments and answers, [MCP.md](MCP.md)) | inventory:read, and findings:read for findings |
| POST | `/api/mcp` (the MCP server, for AI assistants: API tokens only, [MCP.md](MCP.md)) | inventory:read, and each tool's own permission |
| POST | `/api/ingest/{source}` (see docs/DISCOVERY.md) | ingest:write |
| GET | `/api/discovery/summary` | ingest:review |
| GET | `/api/discovery/items?view=pending\|conflicts\|missing\|approved\|rejected&source=&type=&q=` | ingest:review |
| GET | `/api/discovery/items/{id}` | ingest:review |
| GET | `/api/discovery/items/{id}/profile` (the item as the fact sheet it would become) | ingest:review |
| POST | `/api/discovery/items/{id}/approve` `{action: create\|link, factSheetId, fields, relations: [{type, toType, toId}]}` | ingest:review |
| POST | `/api/discovery/items/{id}/reject` · `/reopen` | ingest:review |
| POST | `/api/discovery/items/{id}/changes` `{accept: [fields], dismiss: [fields]}` | ingest:review |
| POST | `/api/discovery/bulk` `{ids, action: approve\|reject}` | ingest:review |
| GET | `/api/discovery/sources` · PUT `/api/discovery/sources/{name}` | ingest:review |
| GET | `/api/fs/{type}/{id}/profile` (patching, usage, departments, functions, interactions, sources) | inventory:read |
| GET | `/api/adapters` (manifests, with connection counts) | ingest:review |
| GET/POST | `/api/connections` · GET/PUT/DELETE `/api/connections/{name}` | ingest:review |
| POST | `/api/connections/{name}/run` | ingest:review |
| POST | `/api/imports/inspect` · `/api/imports/columns` · `/api/imports/preview`: read a spreadsheet, suggest a column mapping, preview it (see [IMPORT.md](IMPORT.md#api)); they change nothing | ingest:review |
| POST | `/api/connection-tests` · GET `/api/connection-tests/{id}` · POST `/api/connection-tests/{id}/preview` | ingest:review |
| GET | `/api/collectors` | ingest:review |
| POST | `/api/collectors` (returns a join code once) · POST `/api/collectors/{id}/join-code` | collectors:manage |
| PUT/DELETE | `/api/collectors/{id}` `{name, zone, disabled}` | collectors:manage |
| GET/POST | `/api/tokens` · DELETE `/api/tokens/{id}` (revoke) | tokens:manage |
| POST | `/api/service-accounts` | tokens:manage |
| GET | `/api/export/json` · `/api/export/csv/{type}` · `/api/export/servicenow` · `/api/export/graphml` | export:run |
| POST | `/api/import` `{format: csv\|json, type, content, mode: upsert\|create}` | import:run |
| GET/POST | `/api/identity-providers` | settings:manage (client secrets are never returned) |
| PUT/DELETE | `/api/identity-providers/{id}` | settings:manage (`env`: mapping and rules only) |
| POST | `/api/identity-providers/test` | settings:manage: reads an issuer's discovery document |
| GET/PUT | `/api/sign-in-policy` | settings:manage: `ssoOnly`, `emergencyUserId`, `mfaForAdmins` |
| GET | `/api/intel` | settings:manage: security data feed settings and status |
| PUT | `/api/intel/settings` | settings:manage (the NVD API key is never returned) |
| POST | `/api/intel/refresh` | settings:manage: starts a refresh in the background |
| POST | `/api/intel/import?kind=kev` or `?kind=eol&product=<name>` | settings:manage: a feed's JSON file |
| GET | `/api/intel/products`, `/api/intel/cpe?q=` | inventory:write: products and CPE search |
| GET/POST | `/api/users` | users:manage |
| PUT/DELETE | `/api/users/{id}` | users:manage |
| POST | `/api/users/{id}/password` | users:manage |
| GET | `/api/roles` · `/api/permissions` | users:manage |
| PUT/DELETE | `/api/roles/{key}` | users:manage |
| GET | `/api/audit?actor=&collection=&action=&q=` | audit:read |
| GET | `/api/settings` | signed in (details need settings:manage) |
| PUT | `/api/settings` | settings:manage |

## Collector agents

Collectors use their own endpoints. `join`, `challenge` and `token` are public and rate-limited; the rest need a collector access token (`tca_…`, 15 minutes), which people's sessions and API tokens cannot use.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/collector/join` `{code, signingKey, sealingKey, hostname, version}` | Enrol with a one-time join code and public keys |
| POST | `/api/collector/challenge` `{collectorId}` | Get a nonce to sign |
| POST | `/api/collector/token` `{collectorId, nonce, signature}` | Exchange an Ed25519 signature for an access token |
| GET | `/api/collector/config?wait=25&tag=` | Connections, sealed secrets and tests for this collector (long-polls for changes) |
| POST | `/api/collector/runs` | Report how a run went |
| POST | `/api/collector/tests/{id}` | Report a connection test's checks and sample |
| POST | `/api/ingest/{source}` | Send items, only for this collector's connections |

## Probes

Administrators (`collectors:manage`) manage enrolment keys and probes; reviewers (`ingest:review`) can list them.

| Method and path | What it does |
| --- | --- |
| `GET /api/probes` | Probes (host, status, last run, notes), enrolment keys, and the probe builds this server can hand out |
| `POST /api/probe-keys` | `{name, source, days, maxHosts}` makes an enrolment key; the answer has the `code` (shown once) and `curlPin`, the certificate pin in curl's `--pinnedpubkey` form |
| `POST /api/probe-keys/{id}/revoke` | Stops new enrolments with the key |
| `PUT /api/probes/{id}` | `{disabled: true}` cuts a probe off at once; `false` lets it back |
| `DELETE /api/probes/{id}` | Forgets a probe (what it reported stays) |

Called by the probe itself, without signing in, and rate-limited per address:

| Method and path | What it does |
| --- | --- |
| `POST /api/probe/enrol` | `{code, hostId, hostname, os, version, publicKey}`: enrols a host with its Ed25519 public key; returns `{probeId, source}` |
| `POST /api/probe/challenge` | `{probeId}`: a nonce to sign |
| `POST /api/probe/token` | `{probeId, nonce, signature}`: a 15-minute `tcpt_` token that can only `POST /api/ingest/{its source}` with items under `host:<its host ID>` |
| `GET /api/probe/download/{os}/{arch}` | A probe build (`linux`, `windows`, `darwin`; `amd64`, `arm64`) |
| `GET /api/probe/install.sh` | The Linux and macOS installer, for this server's address and certificate pin |

Groups, commands and deployments (see [AGENTS.md](AGENTS.md)):

| Method and path | What it does |
| --- | --- |
| `GET /api/agent-groups` | Groups, with how many probes each has, and this server's version |
| `POST /api/agent-groups`, `PUT /api/agent-groups/{id}` | `{name, description, everyHours, collect: {services, network, software, patch}, updates: "auto" or "hold"}` |
| `DELETE /api/agent-groups/{id}` | Deletes a group; its probes move to the default group |
| `POST /api/probes/actions` | `{ids, action}`: `run`, `uninstall`, `cancel` (waiting commands), `group` (with `group`), `disable` or `enable` |
| `POST /api/deployments` | `{collectorId, hosts, ranges, factSheets, port, user, auth, sudo, group, url}`: a draft deployment, with the collector's `sealingKey` |
| `POST /api/deployments/{id}/start` | `{secrets: {password, privateKey, passphrase}}`, each sealed to the collector with context `deploy:<id>/<name>` |
| `GET /api/deployments`, `GET /api/deployments/{id}` | Deployments and their per-server results |
| `POST /api/deployments/{id}/cancel` | Stops servers not yet started |
| `POST /api/host-keys/forget` | `{host, port}`: forgets a server's recorded SSH host key |
| `GET /api/probe/packages` | The packages, with the enrolment code as a placeholder for the browser to fill in |
| `GET /api/probe/install.ps1` | The Windows installer for this server |

Called by probes with their token: `GET /api/probe/config?version=&os=&arch=` (settings, commands and any signed update) and `POST /api/probe/commands/{id}` (`{status, detail}`). Collectors report deployments with `POST /api/collector/deployments/{id}`.

See [PROBE.md](PROBE.md).

## SCIM

`/scim/v2/*` is SCIM 2.0 provisioning (RFC 7643/7644) for identity providers: `Users`, `Groups`, `ServiceProviderConfig`, `ResourceTypes` and `Schemas`, authenticated with a per-provider bearer token (`tcscim_…`), not a session or API token. `GET /api/identity-providers/{id}/scim`, `POST /api/identity-providers/{id}/scim/token` and `DELETE /api/identity-providers/{id}/scim` (settings:manage) turn it on and off. See [SCIM.md](SCIM.md).
