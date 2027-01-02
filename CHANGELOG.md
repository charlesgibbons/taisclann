# Changelog

Notable changes to Taisclann. Versions follow [semantic versioning](https://semver.org); until 1.0, a minor version (0.x) can include changes that need action when upgrading, and its notes say what.

## [0.5.7] - 2027-01-02

### A truer graph

- **Redundancy**: relations in the same **redundancy group** mean a record needs *one of* them. Losing one member puts the record **at risk** rather than affected, shown under *At risk if this fails*; *What it needs* lists each group. Set it when adding a relation, with *redundant?* beside one, or `PUT /api/relations/{id}` (new). See [docs/INTENT_GRAPH.md](docs/INTENT_GRAPH.md#needs-one-of-redundancy).

### New sources

- **OpenTelemetry**: services and which calls which, from Jaeger or service graph metrics in Prometheus.
- **Terraform state**: servers, databases and DNS records your code manages, from state files, an address or HCP Terraform workspaces, linked to the repository; secrets in the state are never copied.
- **Active Directory and AD DNS**: computer accounts and the records of AD-integrated zones over LDAPS, each name linked to its server.
- **Axonius** and **Flexera One** (preview): REST connections written from the vendors' documentation, to be checked against your instance.
- The REST connection can put connection secrets into headers (`${secret:name}`), page through request bodies by offset (`body-offset`), and sign in with an OAuth refresh token.

### Discovery quality

- The review queue is **ranked by what is at stake**.
- **Which source is trusted first**, per type and field: the first source sets the field and the others' differences are not queued.
- A fact sheet's **Sources** tab, with **Split off** and **Back to review** for records merged in error.

### Security checks

- Off until turned on: **certificates and TLS** of public names, **DNS names that could be taken over**, and **server packages against the OSV database**, all as findings. **Trivy** and **Nuclei** run in an optional sandboxed scanner container (`docker build --target scanner`, `docker-compose.scanners.yml`) and send their results in. See [docs/SECURITY_CHECKS.md](docs/SECURITY_CHECKS.md).

### Planned

- 0.5.8 now includes an **approval status on every type**, flagging rogue and unapproved systems, and **AI agent and MCP server discovery**: see [docs/AI_AGENT_DISCOVERY.md](docs/AI_AGENT_DISCOVERY.md).

## [0.5.6] - 2027-01-02

### Two-step sign-in for password accounts

- **An authenticator app** (TOTP), **passkeys and security keys** (WebAuthn), and ten one-use **recovery codes**, set up under **Your account**. After the password, the sign-in page asks for a code or a passkey; each code works once. See [docs/TWO_STEP_SIGN_IN.md](docs/TWO_STEP_SIGN_IN.md).
- **Administrators must use two-step sign-in**, a new choice under Sign-in & identity: an administrator without it is taken to set it up and can do nothing else until they have. **The emergency administrator always needs it when passwords are off.** *Action when upgrading:* if passwords are off, the emergency administrator is asked to set up a second step at their next sign-in.
- **Reset two-step** on the Users page for a lost phone, and `taisclann reset-mfa <email>` when no administrator can sign in. Users show *two-step* when they have it.

### OpenAPI

- The whole API described in **OpenAPI 3.1**, served at `/api/openapi.yaml`. A Go test fails when a route is added or removed without it, and the test harness checks it is valid.

### Two-way CMDB sync

- **ServiceNow CMDB (two-way)** and **Jira Service Management Assets (two-way)** integrations: changes people make to fact sheets of one type are written to the CI or object (found by link, by the discovered item, or by name; created only if asked), and the table or object type is read back into discovery every few hours or on **Read now**. A field map sets each field's direction. Discovery's changes are not sent back, so nothing loops. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md#cmdb-both-ways-servicenow-and-jira-assets).

### Fixes

- **Settings no longer goes blank** when backups are configured but none has been made yet (0.5.5).
- The connections list links each connection's waiting items to its own items in discovery, underlined as links in text should be.
- A collector test no longer fails now and then on a slow machine.

## [0.5.5] - 2027-01-02

### DuckDB 2.0

- **DuckDB 2.0** (long-term support) in place of 1.5. Existing databases are read and written in their own format, so nothing is converted and 0.5.4 can still open them. The first time a new DuckDB version opens a database, a copy of the file is made beside it first. Checked against an encrypted database made by DuckDB 1.5. See [docs/DATA_PROTECTION.md](docs/DATA_PROTECTION.md#upgrading-duckdb).

### Sensitive attributes

- Mark a field **Sensitive** in the metamodel: its values are encrypted again under a field key (AES-256-GCM, bound to the record and field) and shown as `[restricted]`, in fact sheets, lists, searches, exports, the Ask page and the MCP server, to anyone without the new **`sensitive:read`** permission. Saving without the permission keeps the value; conditions on it are refused. `TAISCLANN_FIELD_KEY_FILE` keeps the field key apart from the database.

### Backups and key rotation

- **Scheduled encrypted backups** with `TAISCLANN_BACKUP_DIR` and a backup key of their own: a consistent copy while Taisclann runs, checked by opening it, with a manifest, kept for `TAISCLANN_BACKUP_KEEP_DAYS`. **Back up now** and the list under Settings; `GET` and `POST /api/backups`; a failed backup sends `security.backup_failed`.
- **`taisclann key rotate`** re-encrypts the database under a new key, checks the copy holds every record, and keeps the old file beside it. With Vault or AWS KMS it prints the new wrapped key.

### Updates

- TypeScript 7; `golang.org/x/crypto` 0.62; `klauspost/compress` 1.21, fixing two high-severity advisories.

## [0.5.4] - 2027-01-02

### Findings

- **Clinical system live without a clinical safety case** (high), or with its case still in progress (medium): for applications with a clinical safety case field (the Example Acute Trust adds one) that are in use by their lifecycle.
- **Important application without an owner** (medium): C2 applications with no business or technical owner. C1 applications were already covered.

### Example Acute Trust

- Its description counts 25 applications and SaaS services (it said 24). The Patient Portal's missing owner and the maternity system's missing safety case now show as findings.

### Housekeeping

- [docs/ROADMAP.md](docs/ROADMAP.md) rewritten: the plan to a trial launch at 0.6.5, and a summary of what is done.
- Harness dependencies updated (pytest, Playwright, cryptography).

## [0.5.3] - 2026-12-31

### SCIM provisioning

- **SCIM 2.0** (RFC 7643/7644) at `/scim/v2`, turned on per identity provider under **Administration → Sign-in & identity**, with a bearer token of its own (shown once, kept as a hash). Users, Groups, ServiceProviderConfig, ResourceTypes and Schemas, with the filters, PATCH forms and string booleans that Microsoft Entra ID, Okta and others send. See [docs/SCIM.md](docs/SCIM.md).
- **Groups give roles** through the provider's existing group mapping, matched by display name or external ID, as soon as membership changes. Signing in leaves those roles alone. The last administrator always keeps their role and cannot be disabled or deleted by SCIM.
- **Deprovisioning is immediate:** disabling someone at the provider disables their account, ends their sessions and revokes their API tokens; deleting them deletes the account.
- A provider sees only its own single sign-on accounts, adopts accounts made for "any provider" rather than duplicating them, and can never take over a password account.
- Users show which accounts a provider provisions.

### Documentation

- **[docs/SSO.md](docs/SSO.md):** single sign-on in full: adding providers, who can sign in, roles from groups, multi-factor sign-in, turning passwords off, set-up for Entra ID, Okta, Google Workspace and Keycloak, leavers and troubleshooting.
- **[docs/INTENT_GRAPH.md](docs/INTENT_GRAPH.md):** how the intent graph works and the impact questions it answers, with a worked example.
- **[docs/NHS_ACUTE_TRUST_EXAMPLE.md](docs/NHS_ACUTE_TRUST_EXAMPLE.md):** the Example Acute Trust starter pack, what is in it and things to try.
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) now covers sources too: AWS, Azure, Google Cloud, Steampipe and Cartography.

## [0.5.2] - 2026-12-29

### Integrations

- **Administration → Webhooks is now Integrations**, with kinds of integration beside webhooks, each sent the same events with the same filters, retries and delivery log, in its own system's form. Secrets are kept encrypted and never shown again. See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).
  - **Microsoft Teams** (an Adaptive Card through a channel's Workflows address) and **Slack** (Block Kit through an incoming webhook), with what depends on the record and a link.
  - **PagerDuty** (Events API v2): an alert raised when a finding opens and resolved when it closes, `critical` when C1 systems or special category data are at stake.
  - **Splunk**: every event to the HTTP Event Collector, source type `taisclann:event`.
  - **Microsoft Sentinel**: every event to a custom table through the Logs Ingestion API, signed in as an Entra ID app.
  - **ServiceNow and Jira tickets, both ways:** a ticket raised when a finding opens, a work note or comment when it changes, resolved when it closes; tickets closed in ServiceNow or Jira while the finding remains are noticed within five minutes, shown on the Findings page and sent as `ticket.closed_unresolved`. *Check sign-in* checks the account without raising a ticket.
- **Alerts in:** alert sources with their own secret address take Splunk's webhook alert action or Taisclann's alert JSON (from Sentinel Logic Apps or monitoring), and `POST /api/alerts` takes them with an API token. An alert naming a record, by ID, name, short host name or IP address, becomes a finding on it, ranked by what depends on it, until it is resolved or expires, so a Splunk alert on a server can raise a ServiceNow ticket that names the clinical services at risk.
- **The Splunk Enterprise Security asset lookup:** `GET /api/export/splunk-assets.csv`, with each asset's priority from the criticality of what depends on it.

### History and correlation

- Finding, alert, ticket, lifecycle and review events are kept for 180 days, and the fact sheet's **History** tab shows them with the record's changes.
- Every finding that opens carries **the changes made in the previous 72 hours** to its record and to what the record needs, and **how often it has opened** in 30 days. The Findings page marks findings that keep coming back and shows each finding's tickets.

### Housekeeping

- The webhook code is split into events, integrations, senders, tickets, alerts and history.
- CI no longer fails when GitHub cannot allocate a macOS runner; Linux and Windows must still pass.
- Dependabot version updates, weekly and grouped (Go, npm, GitHub Actions, Docker, the harness's Python).

## [0.5.1] - 2026-12-28

### Ask

- **A new Ask page** answers questions about the estate from the intent graph: what is affected if a record fails, what it needs, why we have it, who to call about it, which open findings reach a part of the organisation, and what a part of the organisation uses and owns, including the levels below. Each answer links to the fact sheets and shows the paths that explain it. Questions are kept in the address, so an answer can be shared as a link.
- **Questions across the whole estate:** which applications (or capabilities, organisations, servers or databases), of chosen criticalities and optionally relied on by one division, depend, directly or through others, on records that meet conditions or have an open finding. For example: C1 applications that depend on a server running Windows Server 2012, and through what.
- The questions are the MCP server's tools, so the app and AI assistants give the same answers. No AI model is involved, and nothing leaves Taisclann. The new `estate_query` tool is available to assistants too.
- Answers about organisations and records no longer include findings for people without the findings:read permission, in the app or through MCP.

## [0.5.0] - 2026-12-28

### Taisclann as a service

- **A control plane** (`taisclann-control`, image target `control`) runs Taisclann for many customers, one isolated instance each: it creates them with their own key, database, hostname and network or namespace, suspends, resumes, upgrades and deletes them, checks their health, and keeps a history of every change. Drivers: Docker (one host) and Helm (Kubernetes, a namespace per customer), and local processes for development. See [docs/SAAS.md](docs/SAAS.md).
- **Crypto-shredding:** deleting a customer destroys its key-encryption key first, so its database and every backup can never be read again, then removes its instance and volume.
- **A shared feed mirror:** instances read CISA KEV, endoflife.date and the NVD from the control plane, which fetches each once, holds the NVD API key and keeps to NVD's rate limit.
- **Tenant identity** (`TAISCLANN_TENANT_ID`): every answer names the tenant, requests for another tenant are refused (421), API tokens start `tc_<tenant>.` and are refused elsewhere, collectors and probes stop if an instance answers as another tenant, and webhooks carry the tenant.

### Discovery through vendors' MCP servers

- Ready-made connections for **Google Cloud's Asset Inventory MCP server** (Google's hosted server, signed in with a service-account key), **ServiceNow's CMDB MCP server** (application services and the servers in their service maps, signed in with OAuth client credentials), **NetBox's MCP server** (devices and virtual machines) and **CloudQuery's MCP server** (AWS, Azure and Google Cloud from its database).
- MCP calls can now page through answers, repeat for each row of an earlier call, fill a tool's one argument whatever it is called, match argument spellings to the tool's own, and be optional. MCP connections can sign in with OAuth client credentials or a Google service-account key. Test connection lists a tool's arguments when a call fails.

### Keys at a key service

- `TAISCLANN_KEY_PROVIDER` = `vault` (Vault or OpenBao Transit, by token or Kubernetes sign-in) or `aws-kms` (with IAM roles for service accounts or EKS Pod Identity), or `file` for one machine: the instance is given its database key wrapped, and asks the service to unwrap it at start-up. `taisclann key create` and `taisclann key wrap` move an existing install to a key service without changing its database.

### Components

- The API is split into components, each declaring its own routes. Optional ones can be turned off with `TAISCLANN_MODULES_OFF` (discovery, connections, collectors, agents, deployments, intel, transfer, packs, webhooks, mcp): they answer 404, do no background work and are hidden in the web app.

### Helm chart

- New values: `tenant.id`, `keyProvider` (name, keyRef, wrappedKey or existingSecret), `setupToken.value`, `serviceAccount` (for the key service), `networkPolicy.controlNamespace` and `networkPolicy.egress` (no route to other pods or services in the cluster).

### Upgrading

- Nothing to do: without a tenant ID or key provider, Taisclann behaves as before. API tokens made before keep working.

## [0.4.2] - 2026-12-28

### What depends on it

- Each relation type now knows which way trouble travels: a server's problem reaches the applications that run on it, an application's reaches the divisions that use it and the capabilities it supports. Taisclann follows these up to the business capabilities and organisations at the top, the reasons a record exists.
- Fact sheets have a **What depends on it** tab: the applications, capabilities and organisations reached, the highest criticality, special category data, the owners to involve, each path up ("pacs-prd-db01 runs PACS, which is used by Radiology, part of Clinical Support Services"), and what the record needs in turn.
- **Findings** are ranked by what is at stake, not severity alone, with a column showing what depends on each record.

### Webhooks

- **Administration → Webhooks:** Taisclann calls your addresses when findings open, close or change, records are added, changed or deleted, discovery has items to review, lifecycle phases begin, packs are installed or removed, and on security events (repeated failed sign-ins, the emergency administrator, role and token changes). Each delivery is signed (HMAC-SHA256), retried for up to nine hours, and logged; filter by severity or by a branch of the organisation, send minimal detail to outside receivers, or use CloudEvents. See [docs/WEBHOOKS.md](docs/WEBHOOKS.md).
- Only `https://` addresses are accepted, and link-local and multicast addresses are refused even after DNS resolution. `TAISCLANN_WEBHOOK_ALLOW_HTTP=true` allows plain http for test systems.

### AI assistants (MCP)

- **An MCP server at `/api/mcp`** for AI assistants and agents, using API tokens only. Its tools search the register, explain a record, show what depends on it and what it needs, list findings ranked by stake, find owners, describe a part of the organisation and show where data came from. `propose` sends a suggested change to the review queue, for a person to approve. Every call is audited. **Administration → AI assistants** shows how to connect Claude, n8n and others. See [docs/MCP.md](docs/MCP.md).
- **MCP discovery:** the new **MCP server** and **Steampipe (MCP)** connections let a collector discover from other MCP servers. They call only the tools their definition names, refuse tools that change things, and start local servers only from the collector's own `TAISCLANN_MCP_SERVERS` list. A `collector-mcp` image adds Turbot's Steampipe MCP server to the collector.

### Upgrading

- Nothing to do. Webhooks are sent only once you add one, and the MCP server answers only API tokens.

## [0.4.1] - 2026-12-27

### Fixed

- With its self-signed certificate, Taisclann no longer sends HSTS. It told browsers to insist on a trusted certificate for that host for two years, so when the certificate changed (another local instance on the same port, or a new data volume) Chrome and Safari refused every request and offered no way past the warning; pages showed "Failed to fetch". HSTS is still sent with a real certificate (`TLS_MODE=files`, or a proxy at an https address). If your browser already holds the old policy, clear it: in Chrome, `chrome://net-internals/#hsts`, delete the domain security policies for `localhost`.

## [0.4.0] - 2026-12-26

### The organisation tree

- Organisations have a **Level**, and **Organisation** in the menu draws the tree from their "is part of" relations, with each one's level, head, headcount and how many applications it uses and owns. Rename the levels in the metamodel to match your own.
- **Department names in other systems:** an organisation can list the names discovery reports for it, such as "HR", so departments from Entra ID, Okta and Intune land on the right part of the tree.

### Starter packs

- **Administration → Starter packs:** demo estates to install and remove again, so people can see how Taisclann works before loading their own data ([docs/PACKS.md](docs/PACKS.md)).
- **Example Acute Trust:** a fictional two-hospital NHS trust with divisions, specialties and corporate directorates, clinical and corporate systems and the interfaces between them, NHS governance fields (Information Asset Owners, SIRO, Caldicott Guardian, clinical safety, DTAC, DSPT essential functions), and problems to find. Its names match the discovery lab's.
- **Example Pet Shop:** a fictional chain of pet shops, with retail fields (data owner, PCI DSS scope, personal data), to show the same tool for an organisation nothing like a trust.
- A preview shows the records, levels and fields a pack adds; records you already have are linked to, not added again. Removing a pack keeps what was changed or linked to your own records, unless you choose to remove everything, and puts the levels and unused fields back.

### Upgrading

- The Organisation type gains the Level and Department names fields. Existing organisations have no level until you give them one.

## [0.3.6] - 2026-12-25

### CMDB connections

- **TOPdesk:** servers and applications from Asset Management, by asset template, with an operator's application password.
- **Jira Service Management Assets** (Cloud): servers, applications and databases by object type, with their attributes, through AQL.
- **iTop:** servers, virtual machines, application solutions and database servers, with what each database server runs on, optionally for one organisation.
- **Freshservice:** assets whose type is a server, with their type fields, and discovered software with installation counts.
- **BMC Helix CMDB:** computer systems, applications and databases from a dataset, signing in for a JWT.
- Each has its own form and a built-in definition that Advanced can replace, as ServiceNow and Lansweeper do, and appears in the set-up guide. They are tested against fakes of each API and through a real collector in the harness, not yet against live instances.

### REST connection

- `flatten` makes nested attributes plain fields: lists of name and value pairs, or objects whose keys carry an ID.
- An `items` path that leads to an object of objects reads its values, each with `_key`.
- `login` authentication: post a user name and password, then send the returned token with a prefix.
- Mappings gain the `or` filter, a fallback to another field: `{name|or:text}`.

### Tests

- The harness runs each new CMDB connection, and the AWS and Azure connections, through a real collector agent against WireMock, with secrets sealed as the browser seals them (plan rows T105 and T106).

## [0.3.5] - 2026-12-25

### Native cloud connections

- **Amazon Web Services:** EC2 instances, RDS databases, Lambda functions, EKS clusters, S3 buckets (with whether each is public) and load balancers, across every enabled region or the ones you list. Requests are signed with Signature Version 4 by Taisclann's own code (checked against AWS's published example), so collectors carry no AWS SDK. An access key, the collector's own credentials (environment or EC2 instance role), and assuming a role in another account are all supported.
- **Microsoft Azure:** virtual machines with their computer names, images and private addresses, SQL databases, PostgreSQL and MySQL flexible servers, Cosmos DB, storage accounts, AKS clusters, App Service and Functions apps, load balancers and application gateways, from one Resource Graph query across every subscription the app can read.
- **Google Cloud:** Compute Engine, Cloud SQL, Cloud Storage, GKE, Cloud Run, Cloud Functions and load balancers from Cloud Asset Inventory, for an organisation, folder or project.
- Each account, subscription or project becomes a **cloud account** that the resources are hosted in. Resources match existing fact sheets by their cloud resource ID first.
- The set-up guide now offers these for AWS, Azure and Google Cloud in place of Steampipe presets. Existing Steampipe connections keep working.
- A region or service that refuses is a warning, and its type is not treated as complete for that run, so nothing is flagged as missing because of it.

## [0.3.4] - 2026-12-25

### Agents

- **Agents** is a new section for everything Taisclann runs on other machines: an overview, probes, collectors (moved from Administration), deployment and groups. See [docs/AGENTS.md](docs/AGENTS.md).
- **Groups** set how often their probes report (1 to 168 hours), what they read (services, ports and connections, software, updates) and whether they update themselves or hold their version.
- **Commands** from the Probes page, for one server or many: report now, move to a group, disable, enable, cancel waiting commands, and remove the probe from the server. Each server shows what is waiting and what it did.
- **Probes check in every 15 minutes** for their group's settings and commands, and report only when due or asked. `taisclann-probe check` is what the schedule runs; `run` reports at once.
- **Signed self-updates.** Groups that keep up to date install the probe build this Taisclann serves, checked against its SHA-256 and an Ed25519 signature from a key each probe is given when it enrols. Hold a group to update in stages.

### Deploying probes

- **Push over SSH** from a collector inside the servers' network, to host names, addresses, IP ranges (up to /22 each) or servers in the register. The account's password or key is sealed in the browser to the collector, so Taisclann never sees it; the collector copies the probe and a one-day, single-purpose enrolment code to each server, installs it (with sudo where needed) and reports server by server. SSH host keys are recorded and a changed one is refused. Windows servers with OpenSSH Server are supported.
- **Packages** with a new key's code built in: an Ansible playbook (Linux, macOS, Windows, with checksums), a PowerShell installer for Intune, Configuration Manager or Group Policy, a PowerShell remoting script for WinRM that uses the administrator's own Windows sign-in, and a shell script.
- `/api/probe/install.ps1` installs on Windows straight from Taisclann, checking a self-signed certificate itself.

### Upgrading

- Probes from 0.3.3 keep working. On their next run they check in, rewrite their schedule to the 15-minute check, and follow their group's settings. They have no update key, so they cannot update themselves until they are enrolled again (any deployment or installer does it in place).
- The Collectors page moved to **Agents → Collectors**; the old address redirects.

## [0.3.3] - 2026-12-25

### A probe for servers

- **`taisclann-probe`**, one file for Linux, Windows and macOS (x86-64 and ARM64), reports what only the server can see. See [docs/PROBE.md](docs/PROBE.md).
  - **The host:** addresses, operating system and version, kernel or build, CPU, memory, serial number, physical or virtual, last start.
  - **Services and ports:** the running services, and each listening TCP port with the process behind it.
  - **Dependencies:** outbound connections to other servers become dependencies on them, labelled with the ports and marked as inferred.
  - **Databases:** the database engines it sees listening become databases that run on the server.
  - **Software:** from dpkg, rpm and apk; Windows' installed programs; macOS applications and Homebrew.
  - **Patch state:** updates and security updates waiting, the CVEs they fix (dnf, yum, zypper, Windows Update), the last update and whether a restart is needed.
- **It only reads.** It opens no port, needs no agent framework, and runs every few hours from a systemd timer (hardened), cron, a launch daemon or a scheduled task that it installs itself.
- **Administration → Probes:** enrolment keys (expiry, a host limit, revoke), each host's status, last run and notes, disable or remove, and the builds for each platform. Installing is one command on Linux and macOS (`curl … /api/probe/install.sh | sudo … sh`, pinned to Taisclann's certificate), and one on Windows.
- **Each host has its own key**, and its token can only send that host's items to its own source. Host IDs are hashes of the machine identifier, and a cloned machine refuses to send until it is enrolled again.
- Everything goes through the **review queue**, as every source does.

### New findings

- **Sensitive service listening on every network:** Remote Desktop, SMB, databases, Redis, Elasticsearch, Docker's API, VNC and others.
- **Restart needed to finish updating.**
- **Installed software past or near its end of life** (endoflife.date).
- **Installed programs with published vulnerabilities** (the NVD), for programs Taisclann can name exactly.
- CVEs from installed software and from missing updates now count towards **Vulnerability being exploited in the wild**.
- Linux distributions' own packages are left to the distribution's security updates. Distributions backport fixes without changing version numbers, so looking them up in the NVD would report vulnerabilities that are not there.

### Ingest API

- Relations can point at their other end by identifiers (`toMatch`, such as an IP address) instead of a key, and carry `via`.
- `keyPrefix` narrows a complete run to one sender's items within a shared source.
- New server fields, in the Discovery group: updates available, restart needed, update tool, last started, fully qualified name, all IP addresses, kernel, architecture, listening ports, outbound connections, running services, installed software, programs installed and probe version. Databases gain Last seen.

## [0.3.2] - 2026-12-25

### Import your own spreadsheets

- **Data → Import → Import a spreadsheet**: an Excel workbook (`.xlsx`) or CSV in any layout, or rows pasted from a spreadsheet. Six steps: the file; the sheet and the header row (found even below a title); the columns; their values; matching; and a preview. See [docs/IMPORT.md](docs/IMPORT.md).
- **Map your own columns.** Each column gets a suggestion with its first values beside it: an existing field (by name, or the usual words for it: *App Owner* → Business owner), a **new field** shaped like its values (date, number, yes or no, choice list, tags, text), a **relationship** to other fact sheets named in it (*Servers*, *Departments*, split on semicolons or commas), or left out.
- **Translate values** onto choice lists (*High* → C1 Business critical), and read UK dates, numbers with commas and £, yes or no, and lists.
- **Preview before anything changes**: new fact sheets, changes to existing ones, rows left out, related fact sheets already in the register, and every value that won't read, row by row.
- **Through the review queue.** Sending adds the new fields to the metamodel and saves the import as a discovery connection; its rows wait in the review queue, with provenance, like any other source. The queue can now be filtered to one source.
- **Next month's file** is recognised by its columns: the wizard offers the earlier import's mapping and updates it.
- The **Spreadsheet or file** connection (formerly *CSV, JSON or YAML file*) reads Excel workbooks too, with a sheet and header row setting, and carries the wizard's column mapping. Excel is read with the standard library, with limits on size, rows, columns and unpacked size; formulas are read as their last values and macros never run.
- Three new endpoints, which change nothing: `POST /api/imports/inspect`, `/api/imports/columns` and `/api/imports/preview`.
- The mapping language gains `each` and `split` (one item per value in a cell), `values` (translations per field) and `lists` (split a field into a list).

### Changed

- CSV files read by the file connection: a blank heading now becomes *Column B* (and so on) rather than being dropped, and repeated headings are numbered (*Name (2)*).

## [0.3.1] - 2026-12-24

### A test harness

- **`make test-all`** runs the automated rows of the test plan in containers, and the new **Test harness** workflow runs them on GitHub on every push, weekly and on demand. Each test names its plan rows (T01…); results go to `test/results/` (`summary.md`, `plan.json`, an HTML report, and each scanner's own report). See [test/README.md](test/README.md).
- **The app in real browsers:** every page in Chromium, Firefox and WebKit at desktop, tablet and phone sizes (no script errors, nothing wider than the screen), axe-core accessibility checks, keyboard navigation and the phone menu.
- **Single sign-on end to end** against a mock OpenID Connect provider (`test/mocks/idp.py`) in a real browser: several providers at once, group-to-role mapping and refusal, MFA by `amr` and by `acr_values`, linking pre-made accounts by email (and never password accounts), disabled users, and SSO-only with the emergency administrator.
- **Discovery against WireMock** through a real collector agent: paging, rate limits and server errors with Retry-After, refused credentials, HTML instead of JSON, slow answers, dropped connections and odd rows.
- **Accounts and security:** set-up tokens, lock-out, password changes, idle and absolute session limits, each built-in role, custom roles, API token scopes and revocation, CSRF, and checks that no password, key, token or client secret appears in API answers, exports or logs. Trivy, a ZAP baseline scan and gitleaks run too.
- **The PowerShell export scripts** run under Pester with every cmdlet mocked, on Linux and on Windows, and the Go adapters read the files they write.
- **Upgrades:** the previous release's data is upgraded, restarted, refused with the wrong key, backed up and restored.

### Fixed (found by the harness)

- A session with an idle limit under four minutes could end while in use, because its last-seen time was refreshed only once a minute.
- The REST adapter fetched the same page up to 1,000 times when an API ignored the paging parameter; it now stops at the repeat and says to check the pagination settings.
- Accessibility: text and links now meet WCAG AA contrast (muted text, links, danger buttons, navigation headings, audit actions); links inside sentences are underlined; fact sheet type badges pick dark or white text to suit their colour; the set-up guide's progress bar and the Security data filter have accessible names. The Database type's default colour is darker.
- On phones, the Environments & DNS page's buttons now wrap instead of widening the page.

## [0.3.0] - 2026-12-24

### Hosting on Civo, AWS, Google Cloud, Azure and OVHcloud

- **A Helm chart** (`deploy/helm/taisclann`): Taisclann as one pod with its own block-storage disk, hardened (non-root, read-only root file system, no capabilities, seccomp, network policy), HTTPS inside the cluster too, a database key and set-up token made once and kept through upgrades and uninstalls, optional single sign-on and an optional collector that joins from a secret. Settings for each cloud's storage are included.
- **OpenTofu set-ups for each cloud, two ways:**
  - **A virtual machine**: Docker with Taisclann behind Caddy (Let's Encrypt certificates), a separate data disk, nightly backups, and on AWS and Google Cloud nightly disk snapshots.
  - **Kubernetes** (EKS, GKE Autopilot, AKS, Civo k3s, OVHcloud Managed Kubernetes): the cluster, Traefik, cert-manager and the chart, with nightly snapshots on AWS and Backup for GKE on Google Cloud.
- `make tofu CLOUD=… ROUTE=vm|kubernetes ARGS=…` runs OpenTofu in a container. See [deploy/README.md](deploy/README.md).
- Releases attach the Helm chart and publish it to `oci://ghcr.io/charlesgibbons/charts/taisclann`.
- Tested in CI: the chart is linted, rendered and validated for every cloud and installed on a kind cluster (set-up token, collector joining, restarts, upgrades and uninstalling), and every OpenTofu set-up is validated. Not yet applied to real accounts on every cloud.

### Other changes

- `taisclann-collector join -if-needed` does nothing if the collector has joined already, for containers that join as they start.

## [0.2.3] - 2026-12-24

### Security findings

- From what discovery already collects: **servers missing security updates** (Defender for Endpoint), **servers not patched for 60 or 120 days**, **databases reachable from the internet**, and **software with a public exploit**.
- **Security data feeds**, each off until turned on under **Administration → Security data**, refreshed daily:
  - **End-of-life dates** from endoflife.date, matched to servers, databases, applications and clusters by product and version (Windows Server, RHEL, Ubuntu, SQL Server, PostgreSQL and others).
  - **CISA's Known Exploited Vulnerabilities**, checked against the CVE IDs that Defender now collects for each server and product.
  - **Published vulnerabilities from the NVD**, for products given a CPE name: search the NVD's dictionary and choose, then the fact sheet's version is looked up. Optional API key.
  - For networks with no internet access, import the files instead; or point the feeds at internal mirrors.
- See [docs/SECURITY_DATA.md](docs/SECURITY_DATA.md) for what each finding means and what each feed sends out.

### Register

- Fact sheets now show the fields Defender, Configuration Manager and the other 0.2.1 connectors fill (missing updates, vulnerabilities, public exploit, CVE IDs, installs), and a **CPE name** for applications and databases. Added on upgrade.

## [0.2.2] - 2026-12-24

### Sign-in and identity

- **Several identity providers**, added and managed under **Administration → Sign-in & identity**, each with its own button on the sign-in page, a discovery test and presets for Microsoft Entra ID, Okta, Google Workspace and Keycloak. A provider set with `TAISCLANN_OIDC_*` keeps working unchanged and appears as "from environment"; accounts it linked before carry on.
- **Roles from groups**: map a provider's groups or app roles to Taisclann roles, when accounts are created or at every sign-in. People in no mapped group get the default role, or can be refused. Changes are audited, and the last administrator always keeps their role.
- **Multi-factor sign-in** can be required per provider, from the ID token's `amr` or `acr` claims (with `acr_values` requested).
- **Turn passwords off** (single sign-on only), keeping one emergency administrator. `taisclann allow-passwords` turns them back on from the command line.
- When adding a single sign-on user, choose which provider they sign in with.

### Phones and tablets

- On narrow screens, a menu button slides the navigation in (it was hidden, leaving no way round the app). Page headings, filters and forms wrap, panels stack, and the sign-in and set-up pages fit the screen.

### Fixes

- A provider that sends `groups` or `amr` as a single string, rather than a list, no longer fails sign-in.
- The lab waits for its fake Steampipe database properly, which could fail a release check.

## [0.2.1] - 2026-12-24

### New discovery sources

- **Okta**: the applications people sign in to, with assigned and active users and departments.
- **Google Workspace**: the third-party apps people have granted access to their Google accounts, with the scopes granted and departments.
- **Microsoft Defender for Endpoint**: servers with the updates they are missing, and software with its known vulnerabilities.
- **Microsoft 365 usage**: active and licensed users of Exchange Online, OneDrive, SharePoint and Teams.
- **Microsoft Configuration Manager (SCCM)** and **Hyper-V or SCVMM**, through PowerShell export scripts (downloadable from the wizard) that a collector reads. An export that is too old fails the run.
- **VMware vCenter**: clusters, ESXi hosts and virtual machines, and what runs on which host.
- **Kubernetes**: a cluster's nodes, and the applications running in it with their container images.
- **GitHub**, **GitLab** and **Azure DevOps**: code repositories, and the applications they build.
- **NHS Organisation Data Service**: an NHS organisation and the sites it operates, by ODS code. (The Spine Directory Service is not read yet; see the discovery guide.)
- All of them are in the set-up guide.

### Register

- New fact sheet types: **Cluster** (technology) and **Code repository** (application), and relations *builds* and *member of*. Organisation kinds gain "Site". These are added on upgrade.

### Security

- Tokens for these sources go only to the configured address over https (plain http only where a test system allows it), and are never sent to a next-page link on another host or to Microsoft 365's report download.

## [0.2.0] - 2026-12-24

### Discovery set-up guide

- A guided first-time set-up, from the tools an organisation has to discovery running: choosing tools, placing and joining collectors, connecting the recommended sources in order (each through the usual wizard, with starting values, and back), a first review, review rules and a summary. A card on the Discovery page offers it until it is finished or hidden.

### New discovery sources

- **ServiceNow CMDB**: servers, applications, business applications (criticality mapped to C1 to C4) and databases, with what runs on what. Retired CIs are left out, and an encoded query can narrow every table.
- **Lansweeper**: servers and network devices (switches, routers, firewalls, access points) from a site, through its Data API.
- **Microsoft Intune** and **Jamf Pro**: the software installed across managed devices and Macs, with how many devices have it, the versions in use and the departments that use it. Runtimes, drivers, updates, Apple's own apps and one-off installs are left out. The application profile shows installs, and departments by device count when there are no sign-ins.
- **Steampipe** presets for AWS Route 53 DNS records and Google Cloud SQL instances.

### Discovery

- REST definitions can join a *lookup* request's rows onto another's (for relationships kept in a table of their own), page with a cursor in a POST body (GraphQL), and number pages from 0.
- Mappings have a `map:` filter to translate values.
- A run with one type far below its last count is treated as broken as a whole: nothing from it is flagged as no longer seen.

### Fixes

- REST paging read only the first page from servers that cap the page size below what was asked for.
- A REST base URL with a path (such as `https://host/jamf`) lost the request's query string.
- The application profile's department bars were empty, and an application without sign-in data showed "active users" with no number.
- Discovery's per-department counts no longer appear as raw attributes on the fact sheet's overview.
- Discovery health findings (failed or suspect runs, missed schedules, offline collectors) now have tests, and the lab checks them.

### Upgrading

Nothing to do: new fields are added to existing metamodels when Taisclann starts.

## [0.1.0] - 2026-12-23

The first release.

### The register

- Fact sheets for applications, interfaces, databases, servers, network devices, cloud accounts, environments, DNS records, SaaS, licences, providers, organisations and business capabilities, with completeness scores. The metamodel is editable in the UI and never rejects extra attributes.
- Lifecycle dates with automatic status, and reports: capability map, application × organisation matrix, lifecycle roadmap and technology risk over time.
- An interactive dependency graph with impact and downstream views.
- Environments, DNS and naming conventions, with a wizard that creates a correctly named server, its DNS record and its relations.
- Findings: hygiene and risk checks over the register.
- Bulk import (CSV and JSON) and exports for ServiceNow, other service management tools, GraphML and a full JSON bundle.

### Discovery

- An adapter SDK and adapters for Microsoft Entra ID, Cartography, Steampipe, any REST API, and CSV, JSON or YAML files.
- A six-step set-up wizard with a live test and a preview, including environment rules.
- Collector agents that join with a one-time code and only connect out. Secrets are sealed in the browser to the collector that uses them.
- Review before anything reaches the register, with provenance for every attribute. Values set by people or other sources are never overwritten without review.
- Application profiles: patching, usage and its trend, departments, functions, interactions and sources.
- Protection against broken runs: a run that suddenly sees far fewer items flags nothing as gone.
- A lab of fake sources, and an end-to-end test of discovery against it that runs in CI.

### Security

- Encrypted at rest (AES-256-GCM DuckDB) and served only over TLS.
- Local accounts and OpenID Connect single sign-on, roles from 15 permissions, an audit log, and scoped, expiring API tokens.
- Password recovery from the command line on the host when no administrator can sign in.
- One container image: non-root, read-only root filesystem, no capabilities.

### Known limitations

- One Taisclann process per database: no clustering yet.
- Discovery adapters have been tested against the lab and emulated sources, not yet against production tenants. Reports of how they behave against real estates are very welcome.
- SCIM provisioning is not available yet (see the roadmap).
