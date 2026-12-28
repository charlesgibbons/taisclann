# AI assistants and MCP

Taisclann speaks the [Model Context Protocol](https://modelcontextprotocol.io) both ways:

- **As a server**, so AI assistants (Claude, ChatGPT, Microsoft Copilot Studio, n8n's AI agent) can ask it about the estate.
- **As a client**, so collectors can discover from other MCP servers, such as Steampipe's.

## Taisclann's MCP server

Every answer carries intent: the path from a record up to the capabilities, divisions and services that depend on it. An assistant can explain what is at stake, not just list facts.

| Address | `https://<your Taisclann>/api/mcp` |
|---|---|
| Transport | Streamable HTTP, without sessions: each POST holds one JSON-RPC message and gets one JSON answer. GET answers 405 (no event stream). |
| Protocol versions | 2025-11-25, 2025-06-18 and 2025-03-26 |
| Authentication | An API token as `Authorization: Bearer tc_…`. A browser session is not accepted. Requests from another site's pages (an `Origin` that isn't Taisclann's) are refused. |

### Tools

| Tool | Needs | Answers |
|---|---|---|
| `search` | inventory:read | Records by name, code or description, across every type |
| `explain` | inventory:read | A record's details, owners and open findings, the paths up to what relies on it, and what it needs |
| `impact` | inventory:read | What is affected if it fails: applications, capabilities, organisations, the highest criticality, special category data, owners and a stake score from 0 to 10 |
| `depends_on` | inventory:read | What it needs, down to servers, networks and suppliers |
| `findings` | findings:read | Open findings ranked by stake and then severity, optionally only those reaching one organisation |
| `who_owns` | inventory:read | Owners of the record, its owning organisations, and the owners of what depends on it |
| `organisation` | inventory:read | A division or team: its place in the tree, what sits below it, the applications it and its levels use and own, and the findings that reach it |
| `provenance` | inventory:read | Who or what set each field and when, and the discovery sources reporting the record |
| `estate_query` | inventory:read | Across the estate: which applications (or capabilities, organisations, servers, databases), optionally of given criticalities and relied on by an organisation, depend on records that meet conditions (`os contains Windows`, `osVersion startsWith 2012`) or have an open finding; each answer with the paths through which it depends |
| `propose` | ingest:write | A suggested record or change, with a reason. It goes to the review queue under the `mcp` source; nothing changes until a person approves it |

Every tool except `propose` is marked read-only. A token sees only the tools its scopes allow, and every call is written to the audit log as `mcp_call`, with its arguments.

### What "depends on" means

Impact follows relations whose failure carries upward:

- a server fails and the applications that **run on** it stop;
- an application fails and the organisations that **use** it lose it, and the capabilities it **supports** are hit;
- a division is **part of** the trust;
- dependencies, interfaces, sign-in, licences and suppliers carry impact the same way.

"Deployed in", "resolves to" and "is owned by" carry none. The stake score is twice the highest criticality reached (C1 counts 4, C4 counts 1), plus one for special category data and one when five or more applications depend on the record.

### Connecting an assistant

1. Under **Administration → API tokens**, make a service account for the assistant. Give its token `inventory:read` and `findings:read`, and `ingest:write` only if it may suggest changes.
2. Connect any MCP client that speaks Streamable HTTP and sends a bearer token. With Claude Code:

   ```
   claude mcp add --transport http taisclann https://taisclann.example.org/api/mcp --header "Authorization: Bearer tc_…"
   ```

   In n8n, add an MCP Client Tool to an AI Agent node, with the address, HTTP Streamable transport and Bearer authentication.

**Administration → AI assistants** shows the address and these steps.

The assistant's answers pass through its AI provider. Check that your data processing agreement with that provider covers what the token can read.

The same questions, apart from `propose`, are on the **Ask** page of the web app, answered by the same code, with no AI model involved. The same impact is also in the web app: a fact sheet's **What depends on it** tab, and the Findings page, which ranks findings by stake (`GET /api/findings?impact=true`, `GET /api/intent/{type}/{id}`).

## Discovering through MCP servers

The **MCP server** connection (`mcp`) lets a collector discover from any MCP server.

- **No AI takes part in a run.** The definition names the tool calls and their arguments, and the collector makes exactly those calls on a schedule. It maps the answers like the REST connection does, and they wait for review like any other source's.
- **Only read-only tools are called.** The collector refuses any tool the server marks as destructive or as not read-only, and any tool the server doesn't offer. Give the server read-only credentials as well.
- **Answers must be data.** A tool's structured content is used if it has one; otherwise its text, read as JSON. `items` is the path to the rows. Without it, a list, or an object holding one list, is used.

```yaml
calls:
  - name: instances
    tool: steampipe_query
    arguments:
      sql: select instance_id, tags ->> 'Name' as name, private_ip_address from aws_ec2_instance
    items: ""          # where the rows are in the answer; empty for the answer itself
items:
  - from: instances
    type: server
    key: "aws:{instance_id}"
    match: [name]
    fields:
      name: "{name|or:instance_id}"
      ipAddress: "{private_ip_address}"
```

The connection reaches its server in one of two ways:

- **Over HTTP** (`transport: http`): an `https://` address, with no authentication, a bearer token or a header. The token is sealed to the collector. The collector handles sessions and answers sent as event streams.
- **As a local program** (`transport: stdio`): the collector starts it. Taisclann can only name a server; the commands come from the collector's own `TAISCLANN_MCP_SERVERS` setting, which only its operator can change:

  ```json
  {"steampipe": {"command": "mcp-server-steampipe", "args": [], "env": {}}}
  ```

  The program gets only `PATH`, `HOME=/tmp`, the `env` above and the connection's sealed **settings for the server program** (`NAME=value` lines), such as a database connection string.

### Ready-made MCP connections

| Connection | Server | What it brings | Sign-in |
|---|---|---|---|
| **Steampipe (MCP)** | Turbot's Steampipe MCP server, started by the `collector-mcp` image | AWS instances and RDS databases; change the SQL for any plugin | Steampipe's database, sealed to the collector |
| **Google Cloud (Asset Inventory MCP)** | Google's hosted `https://cloudasset.googleapis.com/mcp` | Instances, Cloud SQL, GKE clusters and Cloud Run services for a project, folder or organisation | A service-account key with Cloud Asset Viewer |
| **ServiceNow (CMDB MCP server)** | ServiceNow's CMDB MCP Server (store app `sn_cmdb_mcp_server`) | Application services, and the servers in each one's service map, as *runs on* relations | OAuth client credentials (an inbound integration) for an account with the Service Mapping MCP role |
| **NetBox (MCP server)** | NetBox Labs' `netbox-mcp-server`, run with `TRANSPORT=http` | Devices (switches, routers, firewalls and the like become network devices, the rest servers) and virtual machines | Its `MCP_AUTH_TOKEN`, with a read-only NetBox token behind it |
| **CloudQuery (MCP server)** | CloudQuery's `cq-platform-mcp` in PostgreSQL mode | AWS instances and RDS, Azure and Google Cloud virtual machines, from the database CloudQuery syncs into | A read-only database user, sealed to the collector |

Each is the MCP connection with its address, sign-in and calls filled in; under **Advanced** you can replace the calls and mapping. **Test connection** makes one page of each call and, when a call fails, lists the arguments the tool takes.

### Writing calls

| In a call | Does |
|---|---|
| `arguments` | The tool's arguments. Names are matched to the tool's own spelling, so `page_size` works for a tool that wants `pageSize` |
| `argument` | Fills the tool's only required argument, whatever it is called |
| `items` | Where the rows are in the answer (`a|b` tries each); empty for a list, or an object's one list |
| `page` | Fetches every page: `limit` and `size` set the page size; `offset` (counted, or read from `next`) or `token` (read from `next`) moves on; `more` says whether there are more; `max` caps the rows (50,000) |
| `each` | Calls the tool once for every row of an earlier call, with `{field}` in its arguments taken from that row; the row is `{_from}` in the answers. `maxEach` caps the calls (500) |
| `optional` | A call that fails is skipped (a table not synced, say), and the run is then not treated as complete |

When several rows name the same thing (a server in several services' maps), Taisclann sends one item with all their relations.

### Steampipe

**Steampipe (MCP)** (`steampipe-mcp`) is the MCP connection set up for [Turbot's Steampipe MCP server](https://steampipe.io/docs/query/mcp). Its built-in calls read AWS EC2 instances and RDS databases; change the SQL to reach any of Steampipe's plugins.

It runs on a collector built from the `collector-mcp` image, which adds the Steampipe MCP server (and Node.js, which it needs) to the collector and allows it as `steampipe`:

```
docker compose -f docker-compose.yml -f docker-compose.collector-mcp.yml run --rm collector-mcp join https://taisclann:8443
docker compose -f docker-compose.yml -f docker-compose.collector-mcp.yml up -d collector-mcp
```

Steampipe itself runs elsewhere. Give the connection its database as `STEAMPIPE_MCP_WORKSPACE_DATABASE=postgresql://steampipe:…@host:9193/steampipe`, adding `?sslmode=disable` if that database has no TLS.

CI runs this connection against the real Steampipe MCP server, with a Postgres database shaped like Steampipe's (the discovery lab's tables).
