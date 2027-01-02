# Integrations

Taisclann works with other systems in three directions:

1. **Sources: reading the estate in.** Connections read servers, databases, applications, accounts and usage from the tools that already know about them: public cloud (AWS, Microsoft Azure, Google Cloud), Steampipe, CMDBs, device management, identity and more. What they find waits for review before it joins the register. See [Sources](#sources-reading-the-estate-in) below.
2. **Telling other systems what happens.** Chat, on-call, SIEM and ticketing tools are sent events about findings and changes, each with what depends on the record, and ServiceNow and Jira Assets CMDBs are kept in step both ways. See [Sending events out](#sending-events-out) and [CMDB, both ways](#cmdb-both-ways-servicenow-and-jira-assets).
3. **Alerts coming back in.** Splunk, Sentinel or monitoring report a problem on a server, and it becomes a finding ranked by what depends on that server. See [Alerts in](#alerts-in).

## Sources: reading the estate in

Sources are set up under **Discovery → Connect a source**. Each connection runs on a **collector**, a small agent inside your network that connects out to Taisclann and to the source, on a schedule. Credentials are sealed in your browser to that collector, so only the collector can read them. Every connection is read-only. Nothing a connection finds enters the register until someone approves it (or a review rule you set approves it), and a value a person set is never overwritten. How collectors, review and matching work is in [DISCOVERY.md](DISCOVERY.md).

| Area | Sources |
| --- | --- |
| Public cloud | **AWS, Microsoft Azure, Google Cloud** (built in), **Steampipe**, Cartography, **Terraform state** |
| Identity and usage | Microsoft Entra ID, Okta, Google Workspace, Microsoft 365 usage, **Active Directory and AD DNS** |
| Observability | **OpenTelemetry** traces (Jaeger, or service graph metrics in Prometheus from the OpenTelemetry Collector or Grafana Tempo) |
| Asset aggregators | **Axonius**, **Flexera One** IT Visibility (both preview) |
| Devices and software | Microsoft Intune, Jamf Pro, Defender for Endpoint, Configuration Manager (SCCM), Lansweeper |
| CMDBs and service management | ServiceNow, TOPdesk, Jira Service Management Assets, iTop, Freshservice, BMC Helix |
| Virtualisation and containers | VMware vCenter, Hyper-V and SCVMM, Kubernetes |
| Code hosting | GitHub, GitLab, Azure DevOps |
| NHS | NHS Organisation Data Service (and SDS) |
| MCP servers | Google Cloud Asset Inventory, ServiceNow CMDB, NetBox, CloudQuery, Steampipe, or any MCP server ([MCP.md](MCP.md#discovering-through-mcp-servers)) |
| Anything else | Any REST API; Excel, CSV, JSON and YAML files; the ingest API for your own scripts |
| Servers themselves | The Taisclann probe: services, ports, connections, software and updates ([PROBE.md](PROBE.md)) |

### Public cloud: AWS, Azure and Google Cloud

There are three ways to read your cloud estate. Most organisations need only the first.

| | Built-in connections | Steampipe | Cartography |
| --- | --- | --- | --- |
| What you run | Nothing beyond a collector | A Steampipe service, with its plugins | Cartography and a Neo4j database |
| Reads | The resource types below, in every region or the ones you list | Any table of any Steampipe plugin, by SQL | What Cartography has loaded into Neo4j |
| Cloud credentials held by | The collector (sealed) | Steampipe | Cartography |
| Best for | AWS, Azure and Google Cloud themselves | The many other APIs Steampipe covers, and your own queries across them | Organisations already running Cartography |

All three give each resource the same key (such as `aws:ec2:<instance id>`) and match on the cloud resource ID, so a server reported by two of them is still one server.

**AWS (built in).** EC2 instances (servers), RDS databases, Lambda functions (applications), EKS clusters, S3 buckets (databases, with whether each is public) and load balancers, each *hosted in* its AWS account. Taisclann signs AWS requests with its own code: no AWS SDK and no Steampipe.
- Credentials: an access key, or the collector's own (environment variables, or the instance role on EC2). Give a role ARN, and external ID, to read other accounts by assuming a role in each.
- Permissions: the AWS managed policy *SecurityAudit* or *ReadOnlyAccess*; the wizard lists the narrowest set of actions.
- A region or service that refuses (a service control policy, an opt-in region) is a warning, and nothing is marked missing because of it.

**Microsoft Azure (built in).** Virtual machines, Azure SQL databases, PostgreSQL and MySQL flexible servers, Cosmos DB, storage accounts, AKS clusters, App Service and Functions apps, load balancers and application gateways, each *hosted in* its subscription. One Azure Resource Graph query reads every subscription the app registration can see.
- Credentials: an Entra ID app registration's tenant ID, client ID and secret (it can be the same one as for the Entra ID connection).
- Permissions: the built-in *Reader* role, at a management group to cover every subscription below it, or on each subscription. National clouds are supported.

**Google Cloud (built in).** Compute Engine instances, Cloud SQL instances, Cloud Storage buckets, GKE clusters, Cloud Run services, Cloud Functions and load balancer forwarding rules, each *hosted in* its project, from Cloud Asset Inventory across an organisation, folder or project.
- Credentials: a service account's JSON key, and the scope (`organizations/<number>`, `folders/<number>` or `projects/<id>`).
- Permissions: *Cloud Asset Viewer* on that scope, with the Cloud Asset API enabled in the service account's project.

### Steampipe

[Steampipe](https://steampipe.io) turns cloud and SaaS APIs into Postgres tables through its plugins (AWS, Azure, Google Cloud, Okta, GitHub, Cloudflare, Kubernetes, Microsoft 365 and well over a hundred more). The tables are not copies: when queried, the plugin calls the API there and then. Taisclann connects to Steampipe as a Postgres client, runs `SELECT` queries in read-only transactions with a time limit (300 seconds by default), and maps each row to a proposed record.

Run Steampipe as a service where a collector can reach it, for example:

```sh
docker run -d --name steampipe -p 127.0.0.1:9193:9193 \
  -v steampipe-config:/home/steampipe/.steampipe/config \
  ghcr.io/turbot/steampipe service start --foreground --database-listen network
docker exec steampipe steampipe plugin install aws azure gcp
docker exec steampipe steampipe service status --show-password
```

Give each plugin read-only credentials in Steampipe's connection files (Taisclann never sees them), then give the Taisclann connection the host, port (9193) and the service password.

**Presets** work without writing anything:

| Preset | Becomes |
| --- | --- |
| `aws_ec2_instance` | **Server** (named from its `Name` tag), *hosted in* its AWS account |
| `aws_rds_db_instance` | **Database** (engine, version, class, endpoint, public access, encryption) |
| `aws_route53_record` | **DNS record** (type, values or alias, TTL, zone) |
| `azure_compute_virtual_machine` | **Server** (size, OS, power state, IP addresses, resource group), *hosted in* its subscription |
| `gcp_compute_instance` | **Server** (machine type, status, zone, IP address), *hosted in* its project |
| `gcp_sql_database_instance` | **Database** (engine and version, machine type, state, IP address) |

*Test* checks that each chosen preset's table exists, which tells you whether its plugin is installed.

**Your own queries** reach any plugin, and can join and aggregate across them. This one makes each Entra ID department an organisation, with its headcount:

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

The mapping is the same as for every other source ([DISCOVERY.md](DISCOVERY.md#mappings)): the record type, its key, how to match an existing record, its fields, and its relations.

**Steampipe through MCP.** The *Steampipe (MCP)* connection reaches the same data through Turbot's Steampipe MCP server instead of SQL, from a collector built from the `collector-mcp` image ([MCP.md](MCP.md#steampipe)). The SQL connection above is simpler and more precise; use MCP if you already run Steampipe's MCP server.

### Cartography

If you run [Cartography](https://github.com/cartography-cncf/cartography), Taisclann reads its Neo4j graph with read-only Cypher: AWS accounts, Azure subscriptions and Google Cloud projects become cloud accounts; EC2 instances, Azure virtual machines and Compute Engine instances become servers; RDS instances and Azure SQL databases become databases; and Route 53 records become DNS records that *resolve to* the instance they point to.

## Sending events out

Set these up in **Administration → Integrations** (settings:manage). Every integration is sent the same events as a [webhook](WEBHOOKS.md), carrying what depends on the record, and has the same filters (events, severity, branch of the organisation), retries and delivery log. Each kind sends them in the form its system expects.

| Kind | Group | What it does |
| --- | --- | --- |
| Webhook | Any system | Taisclann JSON or CloudEvents, signed ([WEBHOOKS.md](WEBHOOKS.md)) |
| Microsoft Teams | Chat | An Adaptive Card in a channel |
| Slack | Chat | A Block Kit message in a channel |
| PagerDuty | Incidents | Raises an alert when a finding opens and resolves it when the finding closes |
| Splunk | SIEM | Every event to the HTTP Event Collector |
| Microsoft Sentinel | SIEM | Every event to a custom table through the Logs Ingestion API |
| ServiceNow | Tickets | Raises, updates and resolves a ticket for each finding, and notices tickets closed in ServiceNow |
| Jira | Tickets | The same, with Jira issues |

Secrets (tokens, passwords, client secrets, routing keys) are encrypted with the rest of the database, are never shown again, and are kept when an integration is edited unless a new one is typed. **Send test** sends a test event; for ticket systems it is **Check sign-in**, which signs in and looks up the project or table without raising a ticket.

Integrations need the `webhooks` module (on by default). Findings are watched, and their history kept, whether or not anything is subscribed.

### Chat

**Microsoft Teams.** In the channel, open **Workflows** and choose *Post to a channel when a webhook request is received*. Copy the address it gives and paste it as the integration's address. (Office 365 connectors are being retired; Taisclann uses Workflows.) Each event is a card with its title, what depends on the record (applications, organisations, criticality, special category data, owners) and a button to open it in Taisclann.

**Slack.** Create a Slack app with **Incoming Webhooks** for the channel and paste its address. Messages use Block Kit, with the same content.

Choose the events with care: for most channels, findings opened and resolved at high severity, and security events, are enough.

### PagerDuty

Add an **Events API v2** integration to the PagerDuty service and paste its integration (routing) key. Choose the EU region if your account is on the EU service.

- A finding opening triggers an alert with the dedup key `taisclann:finding:<id>`; the finding closing resolves it. A finding opening again while its alert is open does not raise a second one.
- PagerDuty severity follows the finding's: high is `error`, or `critical` when what depends on the record is at stake (a stake of 7 or more: C1 systems, special category data); medium is `warning`; low and info are `info`.
- Custom details carry what depends on the record and the link.
- PagerDuty takes findings, alerts in, ticket events and security events only. Record changes and other events are not offered.

### Splunk

**Events to Splunk.** Create an HTTP Event Collector token and give Taisclann the Splunk address (such as `https://splunk.example.org:8088`) and the token. Optionally name an index; the source type is `taisclann:event` unless you change it. Each event goes to `/services/collector/event` with `source=taisclann` and `host` set to your Taisclann's host name, and its JSON is the webhook payload, so in Splunk:

```
index=itops sourcetype="taisclann:event" type="finding.opened"
| spath data.impact.highestCriticality
| stats count by data.record.name, data.impact.highestCriticality
```

**The asset lookup for Splunk Enterprise Security.** `GET /api/export/splunk-assets.csv` (export permission, or the **Splunk asset lookup** button) gives every server, network device and database in the Asset and Identity framework's asset lookup columns: `ip, mac, nt_host, dns, owner, priority, lat, long, city, country, bunit, category, pci_domain, is_expected, should_timesync, should_update, requires_av`. `priority` comes from the highest criticality of what depends on the asset (C1 is `critical`, C2 `high`, C3 `medium`, C4 `low`, otherwise `unknown`), so notable events on the servers behind PACS rank first; `is_expected` is true for critical and high assets; `bunit` is a part of the organisation that relies on it; `category` is `taisclann|<record type>|<kind>`; `owner` is the technical owner. Fetch it on a schedule with an API token (export:run):

```
curl -sH "Authorization: Bearer $TAISCLANN_TOKEN" https://taisclann.example.org/api/export/splunk-assets.csv -o taisclann_assets.csv
```

and add it as an asset lookup in **Configure → Data enrichment → Asset and Identity Management**.

**Alerts from Splunk.** See [Alerts in](#alerts-in): give a Splunk correlation search or saved search the **Webhook** alert action with the alert source's address.

### Microsoft Sentinel

Taisclann sends every event, as a row, to a custom table through the **Logs Ingestion API**.

1. In the Log Analytics workspace, create a custom table `TaisclannEvents_CL` (DCR-based) with the columns below, and a data collection endpoint if your workspace needs one.
2. Create a data collection rule with the stream `Custom-TaisclannEvents_CL`, sending to that table. Note its **immutable ID** (`dcr-…`).
3. Register an app in Entra ID, create a client secret, and give the app **Monitoring Metrics Publisher** on the data collection rule.
4. In Taisclann, give the ingestion address (the data collection endpoint, or the rule's own logs ingestion endpoint), the directory (tenant) ID, application (client) ID, client secret and the rule's immutable ID.

| Column | Type | What |
| --- | --- | --- |
| TimeGenerated | datetime | When it happened |
| EventId | string | Unique to the event |
| EventType | string | Such as `finding.opened` |
| Severity | string | high, medium, low or info |
| Title, Summary | string | In words |
| RecordType, RecordId, RecordName | string | The record it is about |
| FindingRule | string | For findings |
| HighestCriticality | string | Of what depends on the record |
| Organisations, Applications | string | Names, comma-separated |
| Link | string | To the record in Taisclann |
| Tenant | string | Taisclann's tenant ID, if set |
| Data | dynamic | The whole webhook payload |

Then, for example, an analytics rule:

```
TaisclannEvents_CL
| where EventType == "finding.opened" and HighestCriticality startswith "C1"
```

To bring Sentinel incidents into Taisclann, use a Logic App (playbook) that posts to an alert source; see [Alerts in](#alerts-in).

### Tickets: ServiceNow and Jira

Ticket integrations take finding events only. Subscribe them to `finding.opened`, `finding.changed` and `finding.resolved` (the default), at the severities you want tickets for.

| When | What happens |
| --- | --- |
| A finding opens | A ticket is raised with the finding, the record, what depends on it and its owners, and a link. ServiceNow: urgency and impact from the severity and what is at stake, and `correlation_id` `taisclann:<finding id>`. Jira: an issue in the project, labelled `taisclann` and with the rule |
| A finding opens again while its ticket is open | Nothing new: the ticket stands |
| A finding changes (its severity) | A work note (ServiceNow) or comment (Jira) |
| A finding closes | The ticket is resolved: ServiceNow's state when resolved and resolution code; Jira's first transition to a *done* status |
| The ticket is closed in ServiceNow or Jira while the finding remains | Taisclann notices within five minutes, shows it on the Findings page as *closed, not fixed*, and sends `ticket.closed_unresolved` to other integrations |

Each finding's tickets show on the **Findings** page, linked to the ticket.

**ServiceNow.** Give the instance address and either a service account with the `itil` role (basic sign-in) or an OAuth application with the client credentials grant. The table defaults to `incident`; set an assignment group and caller by name or `sys_id`. The state when resolved defaults to 6 (Resolved) and the resolution code to *Solved (Permanently)*: change them if your instance differs.

**Jira.** Give the site address (`https://example.atlassian.net`, or Jira Data Center's) and either an account's email and API token (Cloud) or a personal access token (Data Center), the project key and the issue type (default *Task*).

### CMDB, both ways: ServiceNow and Jira Assets

*ServiceNow CMDB (two-way)* and *Jira Service Management Assets (two-way)* keep one fact sheet type (applications by default) in step with a CMDB table or an Assets object type.

| Direction | What happens |
| --- | --- |
| Out | When someone creates or changes a fact sheet of that type, the fields it sends are written to its CI or object: only the fields that changed. It is found by an earlier link, by the discovered item it was approved from, or by its name. If none matches it is left alone, unless **Create CIs for new fact sheets** is on. Taisclann never deletes in the CMDB |
| In | Every 1, 6 or 24 hours (or on **Read now**), the table or object type is read and goes through discovery as a source of its own (`servicenow-cmdb-…` or `jira-assets-…`). Reviewers, auto-approval and source trust then decide what reaches the register, and which side wins on each field ([DISCOVERY.md](DISCOVERY.md)) |

Changes that discovery makes are not sent back out, so a value never goes round in circles.

**The field map** has one line per field: the Taisclann field, the direction, and the CMDB's field (ServiceNow) or attribute name (Assets).

```
name <-> name
description <-> short_description
version <- version
owner -> u_business_owner
```

`<->` both ways, `->` out only, `<-` in only. A line for `name` is needed. Fields marked sensitive in the metamodel are never sent. The default maps name, description and version (ServiceNow) or name and description (Assets).

**ServiceNow.** The instance address, a service account that can read and write the table (or an OAuth client with the client credentials grant), the table (`cmdb_ci_appl` by default) and, if you want, an encoded query to read only some records (such as `operational_status=1`).

**Jira Assets.** The site address and either an account's email and API token (Cloud; the workspace is found for you) or a personal access token (Data Center), and the object type ID. An AQL filter reads only some objects (such as `Status = Live`). **Check sign-in** reads the object type's attributes and says if the field map names one it lacks.

Each integration's last read shows on the Integrations page, with a link to its items in discovery.

## Alerts in

Other systems can tell Taisclann that something is wrong with a server, application or other record. An alert naming a record becomes a finding on it (rule `external-alert`), ranked by what depends on the record like any other finding, until it is resolved or expires (72 hours by default, renewed by each repeat). Other integrations hear of it as `alert.received`, then as `finding.opened`, so a Splunk alert on a server can raise a ServiceNow ticket that names the clinical services at risk.

**Alert sources.** Add one in **Administration → Integrations → Alerts in**. Each has its own secret address, shown once, because Splunk's webhook alert action and Logic Apps cannot add headers:

```
POST https://taisclann.example.org/api/alert-in/tca_…
```

- **Splunk**: the body of Splunk's *Webhook* alert action. The search name is the alert's title, `results_link` its link, and the first of the source's match fields found in `result` names the record (by default `dest, dest_host, host, nt_host, dest_ip, dvc, src_host, ip`). `severity` or `urgency` in the result sets the severity; `status=resolved` or `closed` resolves the alert. One alert is kept per search and host.
- **Any system**: Taisclann's alert JSON:

```json
{
  "key": "disk-full",
  "title": "Disk nearly full",
  "detail": "/var at 95%",
  "severity": "warning",
  "status": "open",
  "link": "https://monitoring.example.org/alerts/123",
  "expiresHours": 24,
  "record": {"name": "pacs-prd-db01"}
}
```

`record` can give `type` and `id`, `name`, or `ip`. Names match a record's name, or its short host name (`pacs-prd-db01.trust.nhs.uk` matches `pacs-prd-db01`), and IP addresses match a server's IP address fields. Severities accept critical, high, error, major (high); medium, warning; minor, low; info, informational, notice. Send the same `key` with `"status": "resolved"` to resolve it (the title can then be left out).

With an API token (`ingest:write`), post the same JSON to `POST /api/alerts`, adding `"source"` to name the sender.

**Sentinel incidents.** A Logic App triggered by Sentinel incidents can post each incident's title, severity, entities' host names and status to an alert source address in the *any system* form.

Alerts that match no record are kept and listed, but are not findings. Open alerts are listed under **Alerts in**, where they can be resolved by hand. Alerts are kept for 30 days after they last changed.

## History and correlation

Taisclann keeps a log of finding, alert, ticket, lifecycle and review events for 180 days. Changes to records stay in the audit log. Together they give:

- **The fact sheet's History tab**, with changes to the record and what happened to it (findings opening and closing, alerts, tickets) in one list. Finding, alert and ticket events are shown only to people with findings:read.
- **Recent changes on every finding that opens:** `data.recentChanges` lists changes in the last 72 hours to the record and to what it needs (its servers, databases and other dependencies, three levels down), newest first, with who made them and which fields changed: usually the first question when something breaks.
- **How often a finding has opened:** `data.timesOpened` counts this time and the times before in 30 days. The Findings page marks a finding that has opened more than once.

## API

| Method | Path | Permission |
| --- | --- | --- |
| GET, POST | `/api/webhooks` (all kinds; the list includes `kinds`, each with its fields); PUT, DELETE `/api/webhooks/{id}`; POST `/api/webhooks/{id}/test`; POST `/api/webhooks/{id}/pull` (CMDB kinds: read now) | settings:manage |
| GET, POST | `/api/alert-sources`; PUT (`?rotate=true` for a new address), DELETE `/api/alert-sources/{id}` | settings:manage |
| POST | `/api/alert-in/{secret}` | the secret address |
| POST | `/api/alerts` | ingest:write |
| GET | `/api/alerts`; POST `/api/alerts/{id}/resolve` (settings:manage) | findings:read |
| GET | `/api/export/splunk-assets.csv` | export:run |

An integration is created with `kind`, `url` (not for PagerDuty), `events`, `settings` and `secrets`:

```json
{"name": "Service desk", "kind": "servicenow", "url": "https://example.service-now.com",
 "events": ["finding.opened", "finding.changed", "finding.resolved"], "minSeverity": "high",
 "settings": {"auth": "basic", "username": "svc_taisclann", "assignmentGroup": "Infrastructure"},
 "secrets": {"password": "…"}}
```
