# Discovery

Discovery keeps the register up to date from the systems that already know about your estate. Taisclann does not scan networks itself. **Connections** read from existing sources, using **adapters**, and what they find waits for review before it reaches the register.

- An **adapter** knows how to read one kind of source: Microsoft Entra ID, Cartography, a CSV file, a REST API, Steampipe.
- A **connection** is one configured source: an adapter, its settings, its secrets, where it runs and how often. You can have several connections with the same adapter, for example one vCenter per data centre.
- A **collector** is a small agent that runs connections inside a network. Uploaded files need no collector: Taisclann reads them itself.

Everything is set up in the browser under **Discovery → Connect a source** (or **Set up & add → Automated discovery**).

To try all of this without real systems, use the **lab**: a fake estate across a fake Steampipe, a Cartography graph, a mock asset tool, a mock Microsoft Graph and spreadsheets, with a script that changes it. See [lab/README.md](../lab/README.md).

## How it stays safe and correct

- **Nothing enters the register without approval.** Every discovered item lands in **Discovery → To review**. Open an item to see it as the fact sheet it would become: its patching, usage, departments, functions and interactions. Approving creates a fact sheet or links it to an existing one; Taisclann proposes a match when exactly one fact sheet shares an identifier or name. When you approve an application you can also set its criticality, owner and the business capabilities it supports. Rejected items stay rejected on later runs.
- **People's decisions win.** Every attribute records its *provenance*: set by a person, by an import, or by a named connection. Later runs update only fields that are empty or that discovery set. A value a person set, or that another connection reported, is never overwritten: the difference waits under **Changes to review**, which shows where the current value came from. So two sources that disagree (one says `Linux/UNIX`, another `Ubuntu 24.04`) do not overwrite each other on every run. You can mark a connection as **trusted** for particular fields (for example, vCenter for `cpu` and `memory`).
- **Relations follow approval.** Relations a connection reports (a server *hosted in* a cloud account, an application *used by* a department) are created once both ends are approved, and are marked with their source.
- **Missing items are flagged, carefully.** If an approved item is absent from a connection's complete run, it appears under **No longer seen**, and after 30 days becomes a finding. It is never deleted automatically. If a run suddenly sees far fewer items of a type than the last one (under 70% of at least 10, or half or less of at least 4), Taisclann treats the whole run as **suspect** and flags nothing from it, for any type, and the next run is compared with the last good one: a lost permission or an API change should not make the whole estate look decommissioned.
- **Optional auto-approval.** Per connection and type, you can approve **matched** items automatically, or **all** items. The default is to review everything.
- **Health is watched.** Failed runs, suspect runs, connections that miss their schedule and collectors that stop checking in become findings.

## The set-up guide

The first time, use **Discovery → Set-up guide** (a card on the Discovery page offers it until set-up is finished or hidden). It takes an administrator from the tools the organisation has to discovery running:

1. **What you have**: tick the tools in use, from identity and device management to cloud, inventory, CMDBs and spreadsheets.
2. **Where collectors run**: why a collector is needed, where to put one, and adding and joining it in place.
3. **Connect your sources**: the recommended sources in order (identity first, then devices, cloud, inventory, the CMDB and spreadsheets), each opening the usual wizard with sensible starting values (the AWS presets for Steampipe, say) and coming back to the guide. Sources can be skipped for now.
4. **First review**: what *link* and *create* mean, and a good first pass through the queue.
5. **Review rules**: which connections may approve matching items automatically, and where to set trusted fields.
6. **Done**: what is running, what was skipped and what is waiting.

Only the choices are stored; each step's progress comes from the collectors, connections, runs and review queue themselves, so the guide always reflects what is really set up. Anyone who can review discovery can follow it; changing it needs permission to manage collectors.

## Collectors

Add one collector for each network that holds sources: usually one beside Taisclann for cloud and SaaS sources, and one in each data centre or private network for on-premises sources. Collectors only ever connect **out**: to Taisclann and to their sources.

### Add and join a collector

1. In Taisclann, open **Administration → Collectors → ＋ Add collector** (or **＋ New collector** in the wizard). Give it a name and its network zone.
2. Taisclann shows a **join code** once. It works once, for an hour.
3. Join the collector. On the Docker host that runs Taisclann, from your `taisclann` folder:
   ```sh
   docker compose -f docker-compose.yml -f docker-compose.collector.yml run --rm collector join https://taisclann:8443
   docker compose -f docker-compose.yml -f docker-compose.collector.yml up -d collector
   ```
   On another machine (with the `taisclann` image available there):
   ```sh
   docker run -it --rm -v taisclann-collector:/data --entrypoint taisclann-collector taisclann:local join https://taisclann.example.org:8443
   docker run -d --name taisclann-collector --restart unless-stopped --read-only --cap-drop ALL \
     --security-opt no-new-privileges -v taisclann-collector:/data --entrypoint taisclann-collector taisclann:local run
   ```
   `join` asks for the code, so it never appears in your shell history or `docker inspect`. The page shows when the collector is online.

### What joining does

- The collector creates two key pairs that never leave it: **Ed25519** to sign in and **P-256** to receive sealed secrets. They are kept in its `/data` volume, readable only by the collector.
- The join code is `tcj_<collector>.<secret>.<pin>`. Taisclann keeps only the SHA-256 of the secret. The **pin** is the SHA-256 of Taisclann's certificate's public key: the collector checks it before sending anything, so it can trust a self-signed certificate without copying files, and a man in the middle is refused. Failed join attempts are rate-limited.
- After joining, the collector signs in by signing a fresh challenge and gets a **15-minute access token**. That token can only fetch the collector's own connections, send items for them and report runs. It cannot read the register.
- **Disable** a collector to cut it off at once. **Re-join** issues a new code and replaces its keys (secrets sealed to the old keys must be entered again). If Taisclann sits behind a TLS proxy, set `TAISCLANN_COLLECTOR_PIN` to the proxy certificate's pin, or let collectors use a CA file (`-ca-file`).

### Sealed secrets

Passwords, tokens and client secrets typed into the wizard are encrypted **in your browser** to the collector that will use them (ECIES on P-256 with HKDF-SHA256 and AES-256-GCM, bound to the connection and field). Taisclann stores only the sealed value and cannot open it; neither can its database, backups or administrators. Only the collector can. The connection page shows only which secrets are set.

## Probes on servers

Collectors read other systems' APIs. To report what only a server itself can see (its services, listening ports, the servers it talks to, installed software and updates) run the **probe** on it. It runs on Linux, Windows and macOS, only reads, and sends each host for review like any other source. Make an enrolment key under **Administration → Probes** and run the command it gives. See [PROBE.md](PROBE.md).

## Setting up a connection

**Discovery → Connect a source** shows every adapter. The wizard then takes six steps:

1. **Where it runs**: the collector (or, for files, upload or a collector's folder).
2. **Prepare the source**: the exact read-only permissions to ask for, with scripts for the source's administrator and a "copy as a request" button.
3. **Connect**: the adapter's settings. Secrets are sealed when you test or save.
4. **Test**: the collector checks the connection and each permission, and collects a small sample.
5. **Preview**: the sample as Taisclann would see it, with what each item would be linked to, and **environment rules** (below), which you can change and re-check without testing again.
6. **Schedule and review**: how often to run, auto-approval and trusted fields per type. Saving starts the first run.

Each connection's page shows its runs (seen, new, updated, changes, no longer seen), its last access checks, what it can see, its settings (never its secrets) and its review settings, with **Run now**, **Edit**, **Pause**, **Duplicate** (the same source for another environment) and **Delete** (approved fact sheets stay).

**Configure as code instead** (in the wizard) gives a configuration file for the standalone collector; see below.

### Environment rules

For servers and DNS records, a connection can set the **environment**:

- **One environment for everything**, for example a vCenter that only holds production.
- **Work it out per item**: rules such as *folder starts with `/Prod/` → Production*, checked in order; then, optionally, **environment codes in names** from your naming convention (`lon-prd-web-01` → the environment whose code is `prd`); then a fallback, or **unknown**, which reviewers see.

## Adapters

### Spreadsheet or file (Excel, CSV, JSON, YAML)

Spreadsheets, exports from other tools, spend reports, legacy registers. For a spreadsheet in your own layout, **Data → Import → Import a spreadsheet** is easier: it maps each column for you and saves the result as one of these connections ([IMPORT.md](IMPORT.md)).

- **Upload** a file in the wizard (up to 15 MB; Excel `.xlsx` too, choosing the sheet and the header row): Taisclann reads it itself, with no collector. Upload a new file from **Edit** to update.
- Or let a collector read a **folder** on every run, for files another system drops there. With `docker-compose.collector.yml`, put them in `./collector-inputs` and use the pattern `/data/inputs/*.csv`.

Simple settings cover most files: the fact sheet **type**, the **key column** (something that never changes for a row, such as an ID), the **name column** and the columns to **match on**. Every other column becomes a field (`Operating System` → `operatingSystem`); columns with "date" or "patched" in their name become dates. CSV delimiters are detected, and ambiguous dates are read day first, as in the UK. For anything more, write an **advanced mapping** (see [Mappings](#mappings)).

### REST API

Any JSON API, such as Lansweeper, an internal CMDB or a SaaS admin API. Choose the authentication (bearer token, API key header, basic, or OAuth 2.0 client credentials) and describe the requests and mapping in YAML:

```yaml
requests:
  - name: assets
    path: /api/v1/assets
    query: {limit: 500}
    items: data                      # where the list is in each response
    paginate: {type: offset, param: offset, size: 500}
items:
  - from: assets
    type: server
    key: "{id}"
    match: [serialNumber, name]
    fields:
      name: "{hostname|lower}"
      os: "{operatingSystem.name}"
      serialNumber: "{serial}"
      lastPatched: "{lastPatchDate|date}"
```

Pagination types: `offset`, `page` (numbered from 1, or set `start: 0`), `cursor` (with `path` to the next cursor), `body-cursor` (a cursor sent back in a POST body, as GraphQL APIs do: `path` to the cursor, and `set` the body fields for the next page, with `{cursor}` replaced), `next-url` (with `path` to the next URL) and `link-header`. A page shorter than the largest the server has returned, or an empty one, ends the paging, so servers that cap their page size are read in full.

A request can be a **lookup**: its rows are not mapped, but joined onto another request's rows first. This is how relationships kept in a table of their own, as a CMDB's are, reach the records they belong to:

```yaml
requests:
  - name: runs_on
    path: /api/relationships
    query: {type: "Runs on"}
    items: data
    lookup: true
  - name: applications
    path: /api/applications
    items: data
    join:   # each application gets runsOn: the "child" of every relationship whose "parent" is its id
      - {request: runs_on, from: parent, on: id, value: child, as: runsOn}
items:
  - from: applications
    type: application
    key: "{id}"
    fields: {name: "{name}"}
    relations:
      - {type: runs_on, toType: server, toKey: "{runsOn}", split: ","}
```

Only `GET`, and `POST` for query APIs such as GraphQL, are allowed. Taisclann refuses to follow a next link to another host, and requires `https://` unless you allow plain `http://` for a test system. Throttling (`429`, `Retry-After`) is respected.

### Amazon Web Services

EC2 instances (servers), RDS databases, Lambda functions (applications), EKS clusters, S3 buckets (databases, with whether each is public) and load balancers, in every region the account has enabled or the ones you list, with the account itself as a cloud account they are hosted in. Requests are signed with AWS Signature Version 4 by Taisclann's own code, so no AWS SDK or Steampipe is needed.

- **Credentials:** an access key, or the collector's own (environment variables, or the instance role when the collector runs on EC2). Give a role ARN (and external ID) to read another account by assuming a role there.
- **Permissions:** the AWS managed policy *SecurityAudit* or *ReadOnlyAccess*; the wizard lists the narrowest set of actions.
- Instances match existing servers by their ARN, then name, then private IP address; databases and buckets by ARN.
- A region or service that refuses (a service control policy, an opt-in region) is reported as a warning, and that type is not treated as complete, so nothing is flagged as missing because of it.

### Microsoft Azure

Virtual machines (with computer name, image and private IP address), Azure SQL databases, PostgreSQL and MySQL flexible servers, Cosmos DB accounts, storage accounts, AKS clusters, App Service and Functions apps, load balancers and application gateways, with each subscription as a cloud account. One Azure Resource Graph query reads every subscription the app registration can see.

- **Credentials:** an app registration's tenant ID, client ID and secret (the same kind as for Entra ID; it can be the same one).
- **Permissions:** the built-in *Reader* role, given at a management group to cover every subscription below it, or on each subscription.
- National clouds: change the sign-in endpoint and Azure Resource Manager address under Advanced.

### Google Cloud

Compute Engine instances, Cloud SQL instances, Cloud Storage buckets, GKE clusters, Cloud Run services, Cloud Functions and load balancer forwarding rules, with each project as a cloud account, from Cloud Asset Inventory's search across an organisation, folder or project.

- **Credentials:** a service account's JSON key; the scope is `organizations/<number>`, `folders/<number>` or `projects/<id>`.
- **Permissions:** *Cloud Asset Viewer* (`roles/cloudasset.viewer`) on that scope, and the Cloud Asset API enabled in the service account's own project.

### Steampipe

The AWS, Azure and Google Cloud connections above need no Steampipe. Steampipe is still the way to reach the many other APIs its plugins cover.

[Steampipe](https://steampipe.io) exposes hundreds of cloud and SaaS APIs as SQL tables through its plugins. Run it as a service where a collector can reach it (the wizard's *Prepare* step has a container command), then choose **presets** or write your own queries:

| Preset | Becomes |
|---|---|
| `aws_ec2_instance` | **Server** (name from the `Name` tag), *hosted in* its **cloud account** |
| `aws_rds_db_instance` | **Database** (engine, version, class, endpoint, public access, encryption), *hosted in* its account |
| `azure_compute_virtual_machine` | **Server** (size, OS, power state, IPs, resource group), *hosted in* its subscription |
| `gcp_compute_instance` | **Server** (machine type, status, zone, IP), *hosted in* its project |
| `aws_route53_record` | **DNS record** (type, values or alias, TTL, zone), *hosted in* its account |
| `gcp_sql_database_instance` | **Database** (engine and version, machine type, state, IP), *hosted in* its project |

The presets' column names come from the plugins' own table definitions. Your own queries use the same mapping:

```yaml
queries:
  - name: m365_users_by_department
    sql: |
      select department, count(*) as users
      from azuread_user where department is not null
      group by department
    items:
      - type: organisation
        key: "entra:department:{department|lower}"
        match: [name]
        fields: {name: "{department}", kind: Business unit, headcount: "{users|number}"}
```

Queries run in **read-only transactions** with a timeout (300 seconds by default), so a query cannot change anything even by mistake. The keys match Cartography's (`aws:ec2:<instance id>`), and matching on `cloudResourceId` links the same server whichever source reports it.

### MCP servers and Steampipe (MCP)

Ready-made MCP connections cover Google Cloud's Asset Inventory MCP server, ServiceNow's CMDB MCP server (service maps), NetBox's MCP server and CloudQuery's, beside Steampipe. The **MCP server** connection discovers from any Model Context Protocol server, by calling the read-only tools its definition names, on a schedule, with no AI involved. **Steampipe (MCP)** is that connection set up for Turbot's Steampipe MCP server, run by a collector built from the `collector-mcp` image. Programs a collector may start are listed in its own `TAISCLANN_MCP_SERVERS` setting, never chosen in Taisclann. See [MCP.md](MCP.md#discovering-through-mcp-servers).

### ServiceNow CMDB

Reads the CMDB through the Table API with a read-only integration user (the `cmdb_read` role, or `snc_read_only` with read access to the tables below), by basic authentication or OAuth client credentials.

| ServiceNow table | Becomes |
|---|---|
| `cmdb_ci_server` (and its subclasses) | **Server** (name, IP, OS and version, serial, CPUs, location, role, support group, physical or virtual) |
| `cmdb_ci_appl` | **Application** (version, manufacturer, owner, support group), *runs on* its servers |
| `cmdb_ci_business_app` | **Application** (criticality mapped to C1 to C4, owners) |
| `cmdb_ci_db_instance` | **Database** (class as engine, version), *runs on* its server |
| `cmdb_rel_ci` "Runs on::Runs" | the *runs on* relations above |

Retired CIs (`install_status` 7) are left out unless you include them, and an **extra filter** (an encoded query copied from a ServiceNow list) narrows every table, for example to one company. Records match existing fact sheets by serial number and name, so a CMDB alongside cloud and inventory sources gives one fact sheet per server. To read other classes or fields, open **Advanced**, choose *Start from the example* to copy the built-in definition, and edit it: it is an ordinary REST definition.

### TOPdesk, Jira Service Management Assets, iTop, Freshservice and BMC Helix

Five more CMDB and asset management connections, built like the ServiceNow one: a form for the product, and a built-in definition of its requests and mapping that **Advanced** shows and lets you replace. Asset fields are named differently in each installation, so the mapping is where to say what yours are called.

| Product | Reads | Signs in with |
| --- | --- | --- |
| TOPdesk | Servers and applications from Asset Management, by asset template (*Server* and *Application* unless you name others) | An operator's login name and an application password |
| Jira Service Management Assets (Cloud) | Servers, applications and, if you name its object type, databases, with their attributes (IP address, operating system, serial number, owner) | An Atlassian account's email and an API token, with the Assets workspace ID |
| iTop | Servers, virtual machines, application solutions (with business criticality) and database servers, with the server each database server runs on; optionally one organisation's | A user with the REST Services User profile (basic authentication) |
| Freshservice | Assets whose asset type names a server, with their type fields (host name, IP address, operating system, serial number), and discovered software with its installation count | An agent's API key |
| BMC Helix CMDB | Computer systems, applications and databases from one dataset (BMC.ASSET by default), leaving out those marked as deleted | A user with the CMDB Data View role (JWT sign-in) |

These were tested against fake servers that follow each vendor's API documentation, and through a real collector against WireMock in the test harness, but not yet against live instances. If yours answers differently, adjust the definition under Advanced; the REST adapter now supports what these needed, so the same is open to any other product:

- `flatten` turns nested attributes into plain fields: a list of name and value pairs (Jira's attributes) or an object whose keys carry an ID (Freshservice's type fields), with keys lower case with underscores (`attr.ip_address`).
- An `items` path that leads to an object of objects (iTop's `objects`) reads its values, each with `_key`.
- Authentication `login` posts a user name and password to a sign-in address and sends back the token it returns, with a prefix (BMC Helix's `AR-JWT`).
- The `or` filter falls back to another field: `{name|or:text|lower}`.

The Jira Data Center and Server editions of Assets have a different API: connect them with the REST connection.

### Lansweeper

Reads a Lansweeper site through its cloud Data API (GraphQL) with a personal access token.

| Lansweeper asset | Becomes |
|---|---|
| A server operating system, or a Linux, Unix, VMware ESXi or Hyper-V asset | **Server** (name, IP, OS and version, serial, location, last seen) |
| A switch, router, firewall, access point, wireless controller, load balancer or VPN | **Network device** (kind, make and model, firmware, management IP, location) |

Workstations and other assets are left out. As with ServiceNow, *Start from the example* under **Advanced** gives the built-in query and mapping to change, for example to add asset types or fields.

### Microsoft Intune and Jamf Pro

Taisclann records the estate, not each laptop, so device management sources contribute the **software installed across managed devices**: one application per product, with how many devices have it, the versions in use and the departments of the devices' users.

| Field | Intune | Jamf Pro |
|---|---|---|
| Devices with it installed | `installedDevices` | `installedMacs` |
| Versions in use, with counts | `installedVersions` | `installedMacVersions` |
| Devices by department | `departmentDevices`, and *used by* the department | `departmentMacs`, and *used by* the department |

Each source keeps its own fields, so the same product reported by both is not mistaken for a disagreement; the application profile adds them up. Software on fewer than 5 devices is left out, as are runtimes, drivers and updates (the **Leave out names containing** list, which you can change), and Apple's own apps from Jamf. The product's own *version* field is left for people or a CMDB to set: the versions installed on devices are not necessarily the product's.

Installed names often differ from the register's (*Electronic Patient Record Client* against *Electronic Patient Record*), so expect to link some by hand when you review.

- **Intune** uses Microsoft Graph with an app registration (the Entra ID connection's can be reused) that has `DeviceManagementManagedDevices.Read.All`, and `User.Read.All` for departments. Intune's detected software has no install dates, so it gives versions rather than patch dates.
- **Jamf Pro** uses an API client (client credentials) whose role has *Read Computers* and *Read Departments*.

### Microsoft Entra ID

Enterprise applications and app registrations, who uses them, by department, and when they were last used.

| Discovered | Becomes |
|---|---|
| Enterprise application from another publisher | **SaaS service** (vendor from the verified publisher, home page, SSO mode, active users, last used) |
| App registration owned by your tenant | **Application** |
| A department with at least 3 active users of an app in the usage period (30 days) | **Organisation** (business unit), plus *application is used by organisation*, with the number of users |

Microsoft's own first-party apps are skipped unless you include them. The wizard's *Prepare* step has an Azure CLI script that creates the app registration with `Application.Read.All`, `AuditLog.Read.All` (sign-in logs; needs Entra ID P1 or P2) and `User.Read.All`, grants admin consent and prints the client secret. Without the last two permissions, applications are still collected, without usage.

### Cartography (AWS, Azure, Google Cloud)

[Cartography](https://github.com/cartography-cncf/cartography) loads cloud infrastructure and its relationships into Neo4j, with its own read-only cloud credentials. This adapter reads the graph with read-only Cypher over Neo4j's HTTP API.

| Cartography node | Becomes |
|---|---|
| `AWSAccount`, `AzureSubscription`, `GCPProject` | **Cloud account** |
| `AWSEC2Instance`, `AzureVirtualMachine`, `GCPInstance` (not terminated) | **Server**, *hosted in* its account |
| `AWSRDSInstance`, `AzureSQLDatabase` | **Database**, *hosted in* its account |
| `AWSDNSRecord` | **DNS record**, *resolves to* the EC2 instance it points to |

The older labels `EC2Instance` and `RDSInstance` are also accepted.

### Okta

Reads the applications people sign in to through Okta, with an API token (`SSWS`) from a **read-only administrator**. Okta's own apps (the dashboard, admin console and browser plug-in) are left out.

| Discovered | Becomes |
|---|---|
| An active application | **SaaS service** (sign-in method, assigned users, active users and last use from the system log over the usage period, 30 days) |
| A department with at least 3 active users of an app | **Organisation** (business unit), plus *used by*, with the number of users |

### Google Workspace

Reads the third-party apps people have granted access to their Google accounts (OAuth tokens), through a service account with **domain-wide delegation**, acting as an administrator. In the Google Cloud console, create the service account and a JSON key; in the Admin console (**Security → API controls → Domain-wide delegation**), give its client ID the scopes `https://www.googleapis.com/auth/admin.directory.user.readonly` and `https://www.googleapis.com/auth/admin.directory.user.security`. Paste the key into the wizard; it is sealed like any secret.

| Discovered | Becomes |
|---|---|
| An app granted by at least 3 people (Google's own and phone apps left out) | **SaaS service** (users who granted access, the scopes granted) |
| A department (from the user's department, or else their organisational unit) | **Organisation**, plus *used by* |

### Microsoft Defender for Endpoint and Microsoft 365 usage

Both use an Entra ID app registration with a client secret, as for Entra ID, with **application** permissions and admin consent.

- **Defender for Endpoint** (WindowsDefenderATP API: `Machine.Read.All`, `Software.Read.All`, `Vulnerability.Read.All`) gives **servers** with the updates they are missing (`missingUpdates`, `missingUpdateCves`, `patchStatus`), and the software in use with its known vulnerabilities, exposed devices and whether a public exploit exists, with the CVE IDs for each server and product (`cves`, the newest 400), which [Security data](SECURITY_DATA.md) checks against CISA's list of exploited vulnerabilities. Workstations are left out unless you include them.
- **Microsoft 365 usage** (Graph: `Reports.Read.All`) gives Exchange Online, OneDrive, SharePoint and Teams (and Viva Engage where used) as **SaaS services**, with active, inactive and licensed users over the period. If the tenant hides user details in reports, the counts are still correct.

### Microsoft Configuration Manager (SCCM) and Hyper-V or SCVMM

Neither has a web API a collector can read, so a **PowerShell script** does the reading on Windows and writes JSON, and the collector reads the file. The wizard shows each script, with a button to download it.

1. On a Windows machine that can reach the SMS Provider (Configuration Manager), or SCVMM or the Hyper-V hosts, save the script and schedule it daily with Task Scheduler, under an account with the read-only role the wizard lists:
   ```powershell
   .\Export-SccmInventory.ps1 -SiteCode P01 -SiteServer sccm01.example.org -OutFile \\fileserver\taisclann\sccm\inventory.json
   .\Export-HyperVInventory.ps1 -VmmServer vmm01.example.org -OutFile \\fileserver\taisclann\hyperv\inventory.json
   .\Export-HyperVInventory.ps1 -Cluster HVCLUS01 -OutFile \\fileserver\taisclann\hyperv\inventory.json   # without SCVMM
   ```
2. Make the folder available to a collector, in its `/data/inputs` folder (`collector-inputs` beside the compose file).
3. In the wizard, give the file's path as the collector sees it.

An export older than the limit (48 hours) fails the run, rather than being read as an estate that has stopped changing. The scripts are written against Microsoft's documented interfaces; test them on your own systems before relying on them.

| Source | Becomes |
|---|---|
| Configuration Manager server | **Server** (OS and version, IP, serial, model, last update installed as `lastPatched`, last seen) |
| Configuration Manager software on at least 5 devices | **Application** (`sccmDevices`, `sccmVersions`), runtimes and updates left out |
| Hyper-V or failover cluster | **Cluster** |
| Hyper-V host | **Server** (physical, role "Hyper-V host"), *member of* its cluster |
| Virtual machine | **Server** (CPUs, memory, state, IP), *runs on* its host |

### VMware vCenter

Reads vCenter 7.0 Update 2 or later through its REST API, with a vCenter user given the **Read-only** role at the top of the inventory. If vCenter uses its own certificate authority, paste the CA certificate.

| vCenter | Becomes |
|---|---|
| Cluster | **Cluster** (hosts, high availability) |
| ESXi host | **Server** (physical, role "VMware ESXi host"), *member of* its cluster |
| Virtual machine | **Server** (the guest's host name where VMware Tools reports it, CPUs, memory, power state, IP, guest OS), *runs on* its host |

### Kubernetes

Reads one cluster with a service account token bound to a read-only cluster role (the wizard gives the `kubectl` commands). Works with on-premises clusters, AKS, EKS and GKE.

| Kubernetes | Becomes |
|---|---|
| The cluster | **Cluster** (version, nodes) |
| Node | **Server** (role "Container host"), *member of* the cluster |
| Running pods, grouped by namespace and the `app.kubernetes.io/part-of` label (else `app.kubernetes.io/name`, else `app`) | **Application** (container images, running pods), *runs on* the cluster |

System namespaces are left out, and so are pods with none of those labels.

### GitHub, GitLab and Azure DevOps

Read an organisation's (or a GitLab group's) repositories, with a read-only token. Archived repositories are left out unless included.

| Discovered | Becomes |
|---|---|
| Repository | **Code repository** (address, platform, language, visibility, default branch, last activity) |
| The application a repository builds: a GitHub custom property (`application`), or a topic such as `app-patient-portal`, or (Azure DevOps, optionally) its project | **Application**, which the repository *builds* |

### NHS Organisation Data Service

For NHS organisations: reads your organisation and the sites it operates (ODS relationship RE6) from the public ODS ORD API by ODS code. No sign-in is needed, only a collector that can reach `directory.spineservices.nhs.uk`.

| ODS | Becomes |
|---|---|
| Your organisation | **Organisation** (legal entity, ODS code, town and postcode) |
| Each site it operates | **Organisation** (site, ODS code, postcode), *part of* your organisation |

The NHS **Spine Directory Service** (SDS), which lists the systems (accredited systems and endpoints) an organisation uses on Spine, is not read yet: its FHIR API answers questions about a known interaction and organisation, and cannot list everything an organisation has, so it needs a different design.

### OpenTelemetry (traces)

Which services call which, as your traces show it. **Read from** Jaeger (its query address; `/api/dependencies`) or Prometheus (the `traces_service_graph_request_total` metric that the OpenTelemetry Collector's servicegraph connector and Grafana Tempo write). Each service becomes an application, and each call a *depends on* relation from the caller. Calls seen fewer times than you set, services named `unknown_service`, and names you leave out (load generators, health checks) are passed over. Look back 24 hours by default.

### Terraform state

What your infrastructure code manages, linked to the code. **Read the state from** files on the collector (paths or patterns, such as `/states/*.tfstate`), one address (an S3 presigned link, a GitLab state URL; a bearer token if needed), or HCP Terraform / Terraform Enterprise workspaces (an organization, the workspaces or all of them, and a team token that can read state versions).

| Terraform resources | Become |
| --- | --- |
| `aws_instance`, `azurerm_linux_virtual_machine`, `azurerm_windows_virtual_machine`, `azurerm_virtual_machine`, `google_compute_instance`, `vsphere_virtual_machine` | Servers |
| `aws_db_instance`, `aws_rds_cluster`, `azurerm_mssql_database`, `azurerm_postgresql_flexible_server`, `azurerm_mysql_flexible_server`, `google_sql_database_instance` | Databases |
| `aws_route53_record`, `azurerm_dns_a_record`, `azurerm_dns_cname_record`, `google_dns_record_set` | DNS records |

Each says in its description which workspace and resource address built it. Give the **code repository** and each workspace is recorded as a repository that *builds* what it manages. Data sources and other resource types are left out, and **nothing secret is copied**: state can hold passwords and keys, and only names, addresses, sizes and versions are read.

### Active Directory and AD DNS

Over LDAP, from a collector inside the network: `ldaps://` (port 636), or `ldap://` upgraded with StartTLS, with a CA certificate if yours is private. Any domain user can read what it needs, so use a service account with no other rights.

- **Computers**: servers by default (operating systems with *Server* in their name), or all, with their operating system and version. Disabled accounts, and computers that have not signed in for 90 days (you can change it), are left out.
- **DNS**: the A, AAAA and CNAME records in Active Directory-integrated zones (DomainDnsZones and ForestDnsZones), as internal DNS records, each linked to the server it *resolves to* when the name matches a computer. Reverse zones, `_msdcs` and service (`_`) records are passed over; you can name the zones to read.

### Axonius and Flexera One (preview)

Asset aggregators, as REST connections with built-in definitions. **Axonius**: its address, and a service account's API key and secret; devices become servers. **Flexera One IT Visibility**: the zone (EU or US), the organization ID and an API refresh token (exchanged for short-lived access tokens); devices become servers. Both definitions were written from the vendors' API documentation and have been tried only against test stand-ins: check them against your instance's API reference, and adjust the definition under Advanced if your fields differ.

## Reviewing well

### The queue, ranked by what is at stake

Waiting items and changes are in order of **stake**: for an item that would update a fact sheet, that fact sheet's stake in the intent graph (the criticality of what depends on it); for a new item, its own criticality. A change to the server under a C1 system comes before a new spare box. Add `sort=name` to `GET /api/discovery/items` for alphabetical order.

### Which source is trusted first

When two sources disagree about a field (the CMDB says *Windows Server 2022*, the probe on the server says *Windows Server 2022 Datacenter*), each run would otherwise queue the difference. Under **Discovery connections → Which source is trusted first**, list for a type and field the sources in order: the first sets it, and the others' values are not queued. Sources not listed still raise differences, and a value a person set is never overwritten without review. `GET` and `PUT /api/discovery/trust`.

### A fact sheet's sources, and splitting

A fact sheet kept up to date by discovery has a **Sources** tab: the records merged into it, from which sources, and the fields each set. If two different things were merged by mistake (two servers with the same name in different domains), **Split off** makes a fact sheet of its own from that record, and **Back to review** returns it to the queue. Fields it set stay on the old fact sheet until another source or a person sets them. `GET /api/fs/{type}/{id}/sources`, `POST /api/discovery/items/{id}/split` with `new` or `pending`.

## The application profile

Applications and SaaS services have a **Patching, usage and functions** tab, and items under review show the same view:

- **Patching**: the last patch date with its age (*current* up to 35 days, *due* up to 90, then *overdue*), the version, and the patch dates of the servers and databases it runs on.
- **Usage**: active users, last use and the trend over time, and how many devices and Macs have it installed, with the versions in use.
- **Departments**: who owns it and which departments use it, with user counts from sign-ins or, without them, device counts.
- **Functions**: the business capabilities it supports.
- **Interactions**: interfaces, data flows and dependencies, each with its source.
- **Sources**: every connection that reports it, with first and last seen.

Patch dates come from any connection that maps `lastPatched`: an export from endpoint management or a vulnerability tool (file adapter), an API (REST), or Steampipe.

## Mappings

The file, REST and Steampipe adapters share one mapping language. Each rule maps rows to one fact sheet type:

| Key | Meaning |
|---|---|
| `type` | the fact sheet type |
| `key` | a template for a value that never changes for that row; rows without one are skipped |
| `when` | an optional condition: `status == 'Live'`, `cpu > 4`, `name =~ '^lon-'`, `owner` (has a value), `!retired`, joined with `and` / `or` |
| `match` | fields used to find an existing fact sheet, strongest first |
| `fields` | field name → template or fixed value; `name` is required |
| `relations` | `type`, `toType`, `toKey` (a template for the other item's key), optional `split` for several targets in one value |
| `from` | (REST, Steampipe) only rows from this request or query |

Templates put values in braces: `{hostname}`, `{os.name}`, `{ips[0]}`, `{Column Name}`. A template that is a single placeholder keeps the value's type. Filters: `lower`, `upper`, `trim`, `date` (to `YYYY-MM-DD`), `datetime`, `number`, `bool` (Yes or No), `first`, `join`, `split`, `default:text`, and `map:from=to;from=to`, which translates values (a value with no entry becomes empty, so `|default:x` can follow it): `{criticality|map:1 - most critical=C1 Business critical;2 - somewhat critical=C2 Important}`.

Set `complete: false` if a run does not return everything, so nothing is flagged as no longer seen.

## Standalone collectors and configuration as code

For locked-down networks, or to keep settings in Git, a collector can run from a configuration file with an API token instead of joining. Its connections appear in Taisclann, marked *managed in a configuration file*, with their runs; their settings are read-only in the browser.

```yaml
taisclann:
  url: https://taisclann:8443
  tokenFile: /run/secrets/collector_token      # a token with ingest:write (Administration → API tokens)
  caFile: /run/secrets/taisclann-ca.crt        # for the self-signed certificate
connections:
  - name: lansweeper
    displayName: Lansweeper
    adapter: rest
    schedule: 24h
    settings:
      baseUrl: https://api.lansweeper.com
      auth: bearer
      definition: |
        requests: ...
    secretFiles:
      token: /run/secrets/lansweeper_token
```

Keep these secrets in their own folder (such as `collector-secrets/`), never in `secrets/`, which holds Taisclann's database key. Then:

```sh
docker run --rm --network taisclann_default --entrypoint taisclann-collector \
  -v "$PWD/collector.yaml:/etc/taisclann/collector.yaml:ro" -v "$PWD/collector-secrets:/run/secrets:ro" \
  taisclann:local standalone -check        # test access; also -dry-run, -once, -connection <name>
```

The wizard's **Configure as code instead** writes this file for you.

The older one-adapter-per-container files, `docker-compose.entra.yml` and `docker-compose.cartography.yml`, still work, with environment variables (`ENTRA_TENANT_ID`, `NEO4J_URL` and so on) and secret files. New set-ups should use a joined collector instead.

## The ingest API

Any program with a token holding `ingest:write` can send items directly:

```http
POST /api/ingest/{source}
Authorization: Bearer tc_…
Content-Type: application/json

{
  "runId": "2026-12-20-nightly",
  "sourceName": "My CMDB",
  "complete": true,
  "types": ["server"],
  "items": [
    {
      "type": "server",
      "key": "cmdb:srv:12345",
      "data": {"name": "app-prd-01", "ipAddress": "10.0.0.5", "os": "Ubuntu", "lastPatched": "2026-12-01"},
      "match": [{"field": "serialNumber", "value": "XYZ123"}, {"field": "name", "value": "app-prd-01"}],
      "relations": [{"type": "deployed_in", "toType": "environment", "toKey": "cmdb:env:prod"}]
    }
  ]
}
```

- `source` and `key` identify an item across runs. Keep keys stable.
- `match` lists identifiers in order of strength. The first one that matches exactly one fact sheet becomes the proposed link.
- `relations` point to other items from the same source by `toType` and `toKey`.
- A relation can name its other end by identifiers instead of a key: `{"type": "depends_on", "toType": "server", "toMatch": [{"field": "ipAddress", "value": "10.0.0.6"}], "via": "5432/tcp"}`. The first approved item from the same source with that value is used (for `ipAddress`, `ipAddresses` counts too), and failing that a fact sheet with exactly that value. Such relations are marked as inferred. `via` is kept on the relation.
- `keyPrefix` with `complete` makes the run complete for the items whose keys are the prefix or start with it and a colon, so many senders can share a source without flagging each other's items as missing. Probes use it, one host each.
- Send at most 5,000 items per request. Split bigger runs into batches with the same `runId`, and set `complete` and `types` on the last batch only.

The response reports `new`, `updated`, `unchanged`, `conflicts`, `relations`, `missing` and any per-item `errors`.

## Writing an adapter

An adapter is one Go file in `backend/internal/adapters` that implements three methods and registers itself:

```go
type Adapter interface {
    Manifest() adapter.Manifest                                                  // title, settings, permissions, set-up scripts
    Check(ctx context.Context, cfg adapter.Config) []adapter.Check                  // connection and permission tests
    Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error)
}

func init() { adapter.Register(myAdapter{}) }
```

The manifest's fields drive the wizard's form, so an adapter needs no front-end code. Batching, run IDs, retries, scheduling, sealed secrets, run reports, environment rules, approval and provenance are shared. Before writing Go, check whether the REST, file or Steampipe adapter with a mapping already covers the source.

For each adapter:

- **Least privilege**: read-only, with the exact permissions in the manifest.
- **A stable key**: the source's immutable ID, never a name.
- **Match fields** that link to fact sheets other sources created (serial number, cloud resource ID, application ID).
- **Types it covers completely**, returned in `Result.Types`, so missing items are flagged; return an empty list if a run may be partial.
- **Pagination, throttling and timeouts.**
- **No more data than needed**, especially about people.

Test it with `internal/adaptertest`, which runs a real Taisclann in-process and checks the lifecycle every adapter must pass: a second identical run adds nothing; approval creates fact sheets; a source change updates them; a person's value is protected; a removed item is flagged. See `internal/adapters/adapters_test.go` for fake Graph, Neo4j and REST servers, and a Steampipe test that runs against a real Postgres when `TAISCLANN_TEST_POSTGRES=host:port:user:password` is set.
