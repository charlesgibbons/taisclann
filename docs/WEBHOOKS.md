# Webhooks

Taisclann calls an address when something happens, so n8n, Power Automate, Teams, ticketing or security tools can act at once. Manage webhooks under **Administration → Integrations** (settings:manage). A webhook is one kind of integration; Teams, Slack, PagerDuty, Splunk, Sentinel, ServiceNow and Jira, and alerts coming in, are in [INTEGRATIONS.md](INTEGRATIONS.md).

## Events

| Event | When |
|---|---|
| `finding.opened` | A new finding, checked every 15 minutes (at once for an alert), with what depends on the record, `recentChanges` (changes in the last 72 hours to the record and what it needs) and `timesOpened` (in 30 days) |
| `finding.resolved` | A finding no longer applies |
| `finding.changed` | A finding's severity changed |
| `alert.received` | An alert came in from another system ([INTEGRATIONS.md](INTEGRATIONS.md#alerts-in)), with what depends on the record it names |
| `ticket.closed_unresolved` | A ticket was closed in ServiceNow or Jira while its finding remains |
| `record.created`, `record.updated`, `record.deleted` | A fact sheet was added, changed (with what depends on it) or deleted |
| `review.waiting` | Discovery found new items or changes to review |
| `lifecycle.changed` | A lifecycle phase began, such as phase out or end of life |
| `pack.installed`, `pack.removed` | A starter pack was installed or removed |
| `security.signin_failures` | Five or more failed sign-ins to one account within ten minutes |
| `security.emergency_signin` | The emergency administrator signed in with a password |
| `security.roles_changed` | A user's roles changed, or a role's permissions |
| `security.token_created`, `security.token_revoked` | An API token was created or revoked |
| `security.webhook_changed` | A webhook was added, changed or deleted |
| `webhook.test` | Sent by **Send test** |

Subscribe to events one by one, by group (`finding.*`), or to everything (`*`).

Contracts ending, licences over-deployed, unsupported systems, offline collectors and sources no longer seen are findings, so they arrive as `finding.opened`. The first findings check after the first webhook only records where things stand, so a new installation isn't flooded with every finding the estate already has.

## Filters

- **Findings at or above** a severity: `info`, `low`, `medium` or `high`.
- **Only what reaches** one organisation: only events whose impact includes it, such as a division. Events with no impact (security events) aren't sent to such a webhook.
- **Detail:** *full*, or *minimal* (IDs, rule, severity and links only), for receivers outside your network.
- **Format:** Taisclann JSON, or CloudEvents 1.0 (`application/cloudevents+json`, type `org.taisclann.<event>`).

## Payload

```json
{
  "id": "evt_…",
  "type": "finding.opened",
  "time": "2027-01-04T09:12:00Z",
  "source": "https://taisclann.example.org",
  "data": {
    "finding": {"id": "os-unsupported:…", "rule": "os-unsupported", "severity": "high", "title": "Unsupported operating system"},
    "record": {"type": "server", "id": "…", "name": "pacs-prd-db01"},
    "link": "https://taisclann.example.org/fs/server/…",
    "impact": {
      "applications": [{"type": "application", "name": "PACS", "criticality": "C1 Business critical"}],
      "capabilities": [{"type": "business_capability", "name": "Diagnostics"}],
      "organisations": [{"type": "organisation", "name": "Clinical Support Services", "level": "Division or directorate"}],
      "paths": [[{"name": "pacs-prd-db01"}, {"name": "PACS", "via": "runs"}, {"name": "Radiology", "via": "is used by"}]],
      "highestCriticality": "C1 Business critical",
      "specialCategoryData": true,
      "owners": ["Divisional Director, Clinical Support"],
      "stake": 9
    }
  }
}
```

The impact is the same as the MCP server's `impact` tool: see [MCP.md](MCP.md).

## Checking a delivery

Each request carries these headers:

| Header | Holds |
|---|---|
| `Taisclann-Signature` | `t=<unix time>,v1=<hex HMAC-SHA256 of "<time>.<raw body>" with the webhook's secret>` |
| `Taisclann-Event` | The event type |
| `Taisclann-Delivery` | Unique to each delivery |

Compare the signature in constant time, and refuse a time more than five minutes old. The secret (`whsec_…`) is shown once, when the webhook is made or given a new secret.

```python
import hashlib, hmac, time

def verify(secret, header, body: bytes):
    parts = dict(p.split("=", 1) for p in header.split(","))
    if abs(time.time() - int(parts["t"])) > 300:
        return False
    want = hmac.new(secret.encode(), parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts["v1"])
```

## Delivery

- **Answer:** the receiver should return a 2xx status within 15 seconds.
- **Retries:** anything else, including a redirect, is tried again after 1, 5 and 30 minutes, 2 hours and 6 hours, then marked failed.
- **The log:** **Deliveries** lists the last 100 for each webhook. **Send again** resends one. Finished deliveries are kept for 14 days.
- **Addresses:** `https://` only. Plain `http://` is allowed only when the server sets `TAISCLANN_WEBHOOK_ALLOW_HTTP=true`, for test systems.
- **Blocked addresses:** link-local addresses (where cloud metadata services answer) and multicast are refused, both when saving and when connecting, including after DNS resolution.
- **Proxies:** deliveries go through `HTTPS_PROXY` if it is set.

## API

| Method | Path | |
|---|---|---|
| GET | `/api/webhooks` | Integrations of every kind, the event types, and the kinds with their fields |
| POST | `/api/webhooks` | `{name, kind, url, events, minSeverity, branch, detail, format, settings, secrets, enabled}` (`kind` defaults to `webhook`); a webhook's answer has its signing secret, once |
| PUT | `/api/webhooks/{id}` | The same; `?rotateSecret=true` makes a new secret |
| DELETE | `/api/webhooks/{id}` | |
| POST | `/api/webhooks/{id}/test` | Sends `webhook.test` at once and reports the answer |
| GET | `/api/webhooks/{id}/deliveries` | The last 100 |
| POST | `/api/webhooks/{id}/deliveries/{delivery}/resend` | |

All need settings:manage.
