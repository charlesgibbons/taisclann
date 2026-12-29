# Integrations

Taisclann tells other systems when something happens, and takes alerts back from them. Set them up in **Administration → Integrations** (settings:manage). Every integration is sent the same events as a [webhook](WEBHOOKS.md), carrying what depends on the record, and has the same filters (events, severity, branch of the organisation), retries and delivery log. Each kind sends them in the form its system expects.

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

## Chat

**Microsoft Teams.** In the channel, open **Workflows** and choose *Post to a channel when a webhook request is received*. Copy the address it gives and paste it as the integration's address. (Office 365 connectors are being retired; Taisclann uses Workflows.) Each event is a card with its title, what depends on the record (applications, organisations, criticality, special category data, owners) and a button to open it in Taisclann.

**Slack.** Create a Slack app with **Incoming Webhooks** for the channel and paste its address. Messages use Block Kit, with the same content.

Choose the events with care: for most channels, findings opened and resolved at high severity, and security events, are enough.

## PagerDuty

Add an **Events API v2** integration to the PagerDuty service and paste its integration (routing) key. Choose the EU region if your account is on the EU service.

- A finding opening triggers an alert with the dedup key `taisclann:finding:<id>`; the finding closing resolves it. A finding opening again while its alert is open does not raise a second one.
- PagerDuty severity follows the finding's: high is `error`, or `critical` when what depends on the record is at stake (a stake of 7 or more: C1 systems, special category data); medium is `warning`; low and info are `info`.
- Custom details carry what depends on the record and the link.
- PagerDuty takes findings, alerts in, ticket events and security events only. Record changes and other events are not offered.

## Splunk

**Events to Splunk.** Create an HTTP Event Collector token and give Taisclann the Splunk address (such as `https://splunk.example.org:8088`) and the token. Optionally name an index; the source type is `taisclann:event` unless you change it. Each event goes to `/services/collector/event` with `source=taisclann` and `host` set to your Taisclann's host name, and its JSON is the webhook payload, so in Splunk:

```
index=itops sourcetype="taisclann:event" type="finding.opened"
| spath data.impact.highestCriticality
| stats count by data.record.name, data.impact.highestCriticality
```

**The asset lookup for Splunk Enterprise Security.** `GET /api/export/splunk-assets.csv` (export permission, or the **Splunk asset lookup** button) gives every server, network device and database in the Asset and Identity framework's asset lookup columns: `ip, mac, nt_host, dns, owner, priority, lat, long, city, country, bunit, category, pci_domain, is_expected, should_timesync, should_update, requires_av`. `priority` comes from the highest criticality of what depends on the asset (C1 is `critical`, C2 `high`, C3 `medium`, C4 `low`, otherwise `unknown`), so notable events on the servers behind PACS rank first; `is_expected` is true for critical and high assets; `bunit` is a part of the organisation that relies on it; `category` is `taisclann|<record type>|<kind>`; `owner` is the technical owner. Fetch it on a schedule with an API token (export:read):

```
curl -sH "Authorization: Bearer $TAISCLANN_TOKEN" https://taisclann.example.org/api/export/splunk-assets.csv -o taisclann_assets.csv
```

and add it as an asset lookup in **Configure → Data enrichment → Asset and Identity Management**.

**Alerts from Splunk.** See [Alerts in](#alerts-in): give a Splunk correlation search or saved search the **Webhook** alert action with the alert source's address.

## Microsoft Sentinel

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

## Tickets: ServiceNow and Jira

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
| GET, POST | `/api/webhooks` (all kinds; the list includes `kinds`, each with its fields); PUT, DELETE `/api/webhooks/{id}`; POST `/api/webhooks/{id}/test` | settings:manage |
| GET, POST | `/api/alert-sources`; PUT (`?rotate=true` for a new address), DELETE `/api/alert-sources/{id}` | settings:manage |
| POST | `/api/alert-in/{secret}` | the secret address |
| POST | `/api/alerts` | ingest:write |
| GET | `/api/alerts`; POST `/api/alerts/{id}/resolve` (settings:manage) | findings:read |
| GET | `/api/export/splunk-assets.csv` | export:read |

An integration is created with `kind`, `url` (not for PagerDuty), `events`, `settings` and `secrets`:

```json
{"name": "Service desk", "kind": "servicenow", "url": "https://example.service-now.com",
 "events": ["finding.opened", "finding.changed", "finding.resolved"], "minSeverity": "high",
 "settings": {"auth": "basic", "username": "svc_taisclann", "assignmentGroup": "Infrastructure"},
 "secrets": {"password": "…"}}
```
