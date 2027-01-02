# Taisclann

**Taisclann** (Irish: *repository*) is an open-source register of an organisation's IT estate: applications, servers, databases, network devices, cloud accounts, environments, DNS records, SaaS, licences, suppliers and the dependencies between them.

It takes its approach from enterprise architecture tools such as LeanIX (fact sheets, a configurable metamodel, completeness scores and dependency graphs) and is built to hold private organisational data securely: everything is encrypted at rest and served only over TLS.

![Dashboard](docs/images/dashboard.png)

## Features

- **Fact sheets for everything in the estate.** Thirteen starter types (organisations such as business units and regions, applications, interfaces, databases, servers, network devices, cloud accounts, environments, DNS records, SaaS, licences, providers and business capabilities), each with suggested fields and a completeness score.
- **Schemaless documents.** Fact sheets are JSON documents. The metamodel shapes the forms but never rejects data, so you can add any attribute without a migration. You can edit the metamodel in the UI.
- **Reports.** A business capability map (heat-mapped by number of applications or by lifecycle risk), an application × organisation matrix (uses and owns, with roll-up to parent organisations), a lifecycle roadmap, and technology risk over time: technology by lifecycle phase each quarter, plus the applications depending on end-of-life technology.
- **Lifecycle dates.** Applications, SaaS, databases, servers and network devices record when each phase starts (plan, phase in, active, phase out, end of life). The current status follows the dates automatically.
- **Discovery with approval.** A set-up guide takes you from the tools you have to discovery running. Connect sources in the browser with a six-step wizard: permissions to ask for, settings, a live test, a preview with environment rules, then schedule and review settings. Adapters for **Microsoft Entra ID**, **Okta**, **Google Workspace**, **Microsoft 365 usage**, **Microsoft Intune**, **Jamf Pro**, **Configuration Manager (SCCM)**, **Defender for Endpoint**, **VMware vCenter**, **Hyper-V or SCVMM**, **Kubernetes**, **ServiceNow CMDB**, **TOPdesk**, **Jira Service Management Assets**, **iTop**, **Freshservice**, **BMC Helix CMDB**, **Lansweeper**, **GitHub**, **GitLab**, **Azure DevOps**, the **NHS Organisation Data Service**, **Amazon Web Services**, **Microsoft Azure** and **Google Cloud** (read directly, no SDK or Steampipe), **Cartography**, **Steampipe** (hundreds of APIs over SQL), **OpenTelemetry** traces, **Terraform state**, **Active Directory and AD DNS**, **Axonius** and **Flexera One** (preview), any **REST API** and **CSV, JSON or YAML files**. A **probe** for Linux, Windows and macOS servers reports what only the host can see: services, listening ports, the servers it connects to (as dependencies), installed software, missing updates and the CVEs they fix ([docs/PROBE.md](docs/PROBE.md)). Under **Agents**, deploy probes over SSH from a collector or with packages for Ansible, Intune, Group Policy and PowerShell remoting, group them, set what they read and how often, ask for a report, update them with signed builds, or remove them ([docs/AGENTS.md](docs/AGENTS.md)). Collector agents join with a one-time code and only connect out; secrets are sealed in the browser to the collector that uses them. Nothing reaches the register until a reviewer approves it, the queue is ranked by what is at stake, every attribute records its provenance, you choose which source is trusted first for each field, records merged in error can be split, and values people set are never overwritten without review. See [docs/DISCOVERY.md](docs/DISCOVERY.md).
- **A discovery lab.** A fake estate in containers (fake Steampipe, a Cartography graph, mock asset tool, Microsoft Graph, ServiceNow, Lansweeper, Jamf, Okta, vCenter, GitHub and ODS, a Hyper-V export, spreadsheets) and a script that changes it, to try every adapter and scenario without real systems. See [lab/README.md](lab/README.md).
- **Application profiles.** For each application and SaaS service, and for each one awaiting review: patching (with the patch dates of what it runs on), usage and its trend, installs on managed devices and Macs, the departments that use it, the functions it supports, its interactions and the sources that report it.
- **API tokens.** Scoped, hashed and expiring tokens for service accounts and automation.
- **Organisation tree and starter packs.** Organisations sit in a tree with levels you name (Trust, Division, Specialty; or Company, Region, Store), and department names from other systems land on the right branch. Demo packs for a fictional NHS acute trust and a pet shop chain fill an instance with a realistic estate and problems to find, and come out again cleanly ([docs/PACKS.md](docs/PACKS.md); the trust is described in [docs/NHS_ACUTE_TRUST_EXAMPLE.md](docs/NHS_ACUTE_TRUST_EXAMPLE.md)).
- **Dependency graph.** An interactive graph of the whole estate, or of one fact sheet's neighbourhood: impact ("what depends on this?") and downstream views, filtered by type and relation, in four layouts, with PNG export.
- **Environments, DNS and naming conventions.** Define environments with a DNS suffix, network ranges and a naming pattern such as `{app}-{env}-{role}{nn}`. The named-server wizard generates the next free hostname and creates the server, its DNS record and the relations in one go.
- **Set up & add.** A guided hub for adding anything, bulk import (CSV and JSON), metamodel changes and inviting people.
- **Import your own spreadsheets.** An Excel workbook or CSV in any layout: map each column onto existing fields, new fields or relationships, translate values, preview, and send the rows to the review queue. Next month's file is recognised and reuses the mapping ([docs/IMPORT.md](docs/IMPORT.md)).
- **Users, roles and permissions.** Built-in roles (Administrator, Architect, Editor, Auditor, Viewer), custom roles from 15 permissions, and a full audit log.
- **Sign-in.** Local accounts with two-step sign-in (an authenticator app, passkeys or security keys, and recovery codes), which can be required for administrators ([docs/TWO_STEP_SIGN_IN.md](docs/TWO_STEP_SIGN_IN.md)), plus OpenID Connect single sign-on with any number of identity providers (Microsoft Entra ID, Okta, Keycloak, Google and others), their groups mapped to roles, multi-factor sign-in required where the provider reports it, and passwords turned off apart from an emergency administrator ([docs/SSO.md](docs/SSO.md)). SCIM 2.0 provisioning per provider creates, updates and removes accounts and keeps groups, so disabling someone at the provider signs them out and revokes their API tokens at once ([docs/SCIM.md](docs/SCIM.md)).
- **Exports for service management tools.** A ServiceNow CMDB pack (CSV per CMDB class plus `cmdb_rel_ci`), CSV per type (for Jira Service Management Assets, TOPdesk, iTop and so on), GraphML, and a full JSON bundle that Taisclann can import again.
- **What depends on it.** Every relation knows which way trouble travels, so Taisclann follows a record up to the applications, business capabilities and divisions that rely on it. A finding about an unpatched server says which capability and division are exposed, whether special category data is involved and whom to involve, and findings are ranked by what is at stake. Each fact sheet has a **What depends on it** tab. See [docs/INTENT_GRAPH.md](docs/INTENT_GRAPH.md).
- **Ask.** Questions about the estate, answered from what depends on what: what is affected if something fails, what it needs, why it exists, who to call, which risks reach a division, what a division uses, and across the whole estate questions such as "which C1 applications depend on a server running Windows Server 2012?", each answer with the path that explains it. No AI model is involved and nothing leaves Taisclann; AI assistants can ask the same questions through the MCP server.
- **Webhooks.** Findings opening and closing, records changing, discovery waiting for review, lifecycle phases, starter packs and security events call your own addresses, signed, retried and logged, filtered by severity or by a branch of the organisation, in Taisclann's format or CloudEvents ([docs/WEBHOOKS.md](docs/WEBHOOKS.md)).
- **Integrations.** Teams and Slack messages, PagerDuty alerts raised and resolved with findings, every event to Splunk's HTTP Event Collector or Microsoft Sentinel, and ServiceNow or Jira tickets raised, updated and resolved with findings, noticing tickets closed while the risk remains. A ServiceNow CMDB table or Jira Assets object type can be kept in step both ways: changes people make are written to it, and what changes there comes back through discovery. Alerts from Splunk, Sentinel or monitoring come back in as findings on the record they name, ranked by what depends on it, and Splunk Enterprise Security can take Taisclann's asset lookup, prioritised by criticality. Each finding carries the changes made in the three days before it opened ([docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)).
- **Security checks.** Off until turned on: certificates and TLS of public names, DNS names that could be taken over, packages on servers against the OSV database, and Trivy and Nuclei in a sandboxed scanner container, each result a finding ranked by what depends on it ([docs/SECURITY_CHECKS.md](docs/SECURITY_CHECKS.md)).
- **An open API.** Everything the web app does, through a JSON API described in OpenAPI 3.1 at `/api/openapi.yaml` and checked against the server's routes in CI ([docs/API.md](docs/API.md)).
- **An MCP server for AI assistants.** Claude, ChatGPT, Copilot Studio or n8n can ask, with an API token, what something is, what depends on it, who owns it and which findings reach a division. Suggested changes go to the review queue. Collectors can also discover from other MCP servers, such as Steampipe's, calling only read-only tools ([docs/MCP.md](docs/MCP.md)).
- **Run as a service.** A control plane creates one isolated instance per customer, each with its own database, its own key at Vault or AWS KMS (destroying it makes that customer's data unreadable for good), its own network or Kubernetes namespace, and tokens and agents bound to it. It upgrades, suspends and deletes them, checks their health, and serves one shared mirror of the security feeds. Optional parts of Taisclann can be turned off per instance ([docs/SAAS.md](docs/SAAS.md)).
- **Findings.** Hygiene and risk checks run over the register: business-critical systems without owners, missing RTO/RPO, out-of-support servers and devices, unsupported operating systems, unencrypted sensitive databases, over-deployed licences, contracts ending, unsanctioned SaaS and dangling DNS records, plus security findings: servers missing updates or long unpatched, databases open to the internet, software with public exploits and, from optional outside feeds, end-of-life releases (endoflife.date), vulnerabilities being exploited (CISA KEV) and published vulnerabilities (NVD). See [docs/SECURITY_DATA.md](docs/SECURITY_DATA.md).

| Dependency graph | Fact sheet |
|---|---|
| ![Dependency graph](docs/images/dependency-graph.png) | ![Fact sheet](docs/images/fact-sheet.png) |
| **Named server wizard** | **Roles and permissions** |
| ![Naming wizard](docs/images/naming-wizard.png) | ![Roles](docs/images/roles.png) |

## Quick start

You need Docker (Docker Desktop, OrbStack, Colima or Docker Engine). Nothing else is installed on your machine: Go and Node run only inside build containers.

```sh
git clone https://github.com/charlesgibbons/taisclann.git
cd taisclann
make up
```

Then open **https://localhost:8443**, accept the self-signed certificate warning, and complete the set-up wizard. You can choose to load a small fictional sample estate, and later install a fuller demo under **Administration → Starter packs**.

`make up`:

1. creates a random 256-bit database encryption key in `secrets/db_key` (once);
2. builds the image, which runs all the tests, including the encrypted-storage tests;
3. starts Taisclann on `127.0.0.1:8443` with its data in the `taisclann-data` Docker volume.

> **Back up `secrets/db_key` somewhere safe and separate from your data backups.** Without it the database cannot be read. Nobody can recover a lost key.

On Linux with Docker Engine (rather than Docker Desktop), give the container user access to the key file with `sudo chown 65532 secrets/db_key`.

Other commands: `make logs`, `make down`, `make backup`, `make test`, `make test-web`, `make dev` (hot-reloading UI on http://localhost:5173) and `make help`. `make test-all` runs the test harness: the app in three browser engines with a mock identity provider, WireMock and a collector, security scans, the PowerShell scripts and the upgrade path (see [test/README.md](test/README.md)).

Without `make`, run the equivalent by hand:

```sh
mkdir -p secrets && docker run --rm alpine:3 sh -c 'head -c 32 /dev/urandom | base64 | tr -d "=\n" | tr "+/" "-_"' > secrets/db_key
chmod 600 secrets/db_key
docker compose up -d --build
```

### Run the published image instead

Each release is published for amd64 and arm64 (including Apple Silicon) as `ghcr.io/charlesgibbons/taisclann`, so you don't have to build it. In a folder with the release's `docker-compose.yml`:

```sh
mkdir -p secrets && docker run --rm alpine:3 sh -c 'head -c 32 /dev/urandom | base64 | tr -d "=\n" | tr "+/" "-_"' > secrets/db_key
chmod 600 secrets/db_key
export TAISCLANN_IMAGE=ghcr.io/charlesgibbons/taisclann:0.1.0
docker compose pull taisclann && docker compose up -d --no-build
```

Use a specific version rather than `latest`, and read the release notes before upgrading. Releases are listed at <https://github.com/charlesgibbons/taisclann/releases>.

### Forgotten password

If another administrator can sign in, they can set a new password for you under **Administration → Users**. If nobody can, use the command line on the Docker host:

```sh
docker compose stop taisclann                                    # the database allows one process at a time
docker compose run --rm taisclann users                          # lists the email addresses
docker compose run --rm taisclann reset-password you@example.org # prints a new random password
docker compose up -d taisclann
```

If your two-step sign-in is lost too, `docker compose run --rm taisclann reset-mfa you@example.org` clears it.

Sign in with the new password, then choose your own under your account menu. The reset re-enables the account, signs it out everywhere and is written to the audit log. Running it needs access to the host and the database key, which already give full access to the data.

## Hosting in the cloud

Taisclann runs on Civo, AWS, Google Cloud, Azure and OVHcloud, on a virtual machine or on Kubernetes, set up with OpenTofu (run in a container: `make tofu`). See [deploy/README.md](deploy/README.md).

## Production deployment

- Use a real certificate: `TAISCLANN_TLS_MODE=files`, with `TAISCLANN_TLS_CERT` and `TAISCLANN_TLS_KEY` pointing at mounted PEM files. Alternatively, put Taisclann behind a TLS-terminating reverse proxy on a private network with `TAISCLANN_TLS_MODE=proxy` and `TAISCLANN_TRUST_PROXY_HEADERS=true`.
- Set `TAISCLANN_PUBLIC_URL` to the address users type.
- Supply the key as a secret file (`TAISCLANN_DB_KEY_FILE`) from your secrets manager, not as an environment variable.
- Turn on OIDC and enforce MFA at your identity provider.
- Back up the volume and the key separately.

See [SECURITY.md](SECURITY.md) for the full security model and [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for every setting.

## How it is built

| Part | Technology |
|---|---|
| API | Go standard library (`net/http`), no web framework. Three third-party Go libraries: the DuckDB driver, a YAML parser and a Postgres driver (for Steampipe). |
| Storage | [DuckDB](https://duckdb.org) 2.0 with AES-256-GCM database encryption, used as a JSON document store; sensitive fields encrypted again, scheduled encrypted backups and key rotation ([docs/DATA_PROTECTION.md](docs/DATA_PROTECTION.md)) |
| Web app | React 19, TypeScript, Vite, React Router, [Cytoscape.js](https://js.cytoscape.org) with the dagre layout |
| Packaging | One container image (non-root, read-only root filesystem, no capabilities) |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/API.md](docs/API.md).

## Roadmap

Towards a trial launch at 0.6.5: an approval status on everything, with rogue or unapproved systems flagged; AI agents and MCP servers discovered from telemetry and sign-in logs ([docs/AI_AGENT_DISCOVERY.md](docs/AI_AGENT_DISCOVERY.md)); surveys, comments and a control plane front end (0.5.8). See [docs/ROADMAP.md](docs/ROADMAP.md).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Licence

[Apache License 2.0](LICENSE). Copyright 2026 Charles Gibbons and contributors.
