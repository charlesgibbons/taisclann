# AI agent and MCP server discovery

*Planned for 0.5.8. This describes how it will work; the roadmap is in [ROADMAP.md](ROADMAP.md).*

AI agents, and the MCP (Model Context Protocol) servers that give them tools, are arriving in organisations faster than anyone approves them. A developer connects an assistant to a database through an MCP server on their laptop; a team deploys an agent that files tickets; a SaaS product switches on its own agent. Each can read, and sometimes change, real data.

Taisclann finds them, records what they can reach, and **flags any that are not approved**. The same approval flag applies to every system and service in the register.

- [What is recorded](#what-is-recorded)
- [Approved or not: a flag for everything](#approved-or-not-a-flag-for-everything)
- [Where agents and MCP servers are found](#where-agents-and-mcp-servers-are-found)
- [What becomes a finding](#what-becomes-a-finding)
- [Questions it answers](#questions-it-answers)
- [Privacy and what is not collected](#privacy-and-what-is-not-collected)
- [Limits](#limits)

## What is recorded

Two new fact sheet types:

| Type | Fields (main ones) |
| --- | --- |
| **AI agent** | Name, owner, where it runs, the identity it signs in with, the models it uses, approval status, first and last seen, the sources that saw it |
| **MCP server** | Name (as it announces itself), address or command, transport (HTTP or local), the tools it offers and whether each can change data, approval status, first and last seen |

Relations, so the intent graph can follow them:

- an agent **depends on** the MCP servers and AI models it uses;
- an MCP server **connects to** the applications, databases and SaaS services whose data it exposes;
- an agent **is used by** the people or teams that run it, and **runs on** the server or service that hosts it.

So an unapproved MCP server in front of the maternity record is linked to that record, its criticality, its special category data and its owners.

## Approved or not: a flag for everything

0.5.8 adds an **approval status** to every fact sheet type, not only agents:

| Status | Meaning |
| --- | --- |
| Approved | Reviewed and allowed, under the organisation's process (architecture, information governance, clinical safety) |
| Under review | Known, and being assessed |
| Not approved | Refused, or retired: it should not be in use |
| Unknown | Found, but nobody has decided (the starting state of anything discovered) |

How it is set:

- **By people**, on the fact sheet, with who and when in the history.
- **By rules**: for example, every SaaS app whose vendor is on the approved supplier list is *approved*; every MCP server signed by an approved publisher is *approved*; anything else found by discovery starts *unknown*.
- **From an approved list** kept elsewhere (a spreadsheet, a CMDB field, an allow-list in the MCP gateway), read like any other source.

In the review queue, a discovered item that matches **nothing approved** is marked *not in the register and not approved*, and ranked by what it can reach. Approving it there creates the fact sheet as approved; rejecting it records it as *not approved*, so it is flagged if it is seen again.

## Where agents and MCP servers are found

Each source is a connection, run by a collector like any other ([DISCOVERY.md](DISCOVERY.md)). The more of them you connect, the fewer agents go unseen.

### 1. Telemetry: OpenTelemetry traces

The richest source. Agent frameworks and MCP libraries increasingly emit traces following OpenTelemetry's GenAI and MCP semantic conventions:

| What it says | Attributes |
| --- | --- |
| An agent run, and which agent | `gen_ai.agent.name`, `gen_ai.agent.id`, operation `invoke_agent` |
| A model call, and which model and provider | `gen_ai.request.model`, `gen_ai.provider.name` (`gen_ai.system` in older versions) |
| A tool call | `gen_ai.tool.name`, operation `execute_tool` |
| An MCP call | `mcp.method.name` (such as `initialize`, `tools/list`, `tools/call`), `mcp.session.id`, `mcp.protocol.version` |

The OpenTelemetry source (0.5.7, reading Jaeger or Tempo) is extended to read these spans: each distinct agent name becomes an AI agent, each MCP server it reaches (by the server's address and the name it gives at `initialize`) an MCP server, linked as above, with the tools actually called. These conventions are still marked *development* and moved to their own repository in 2026, so both old and new attribute names are read.

### 2. Authentication logs

Agents that reach company data have to sign in, and that leaves a trail even when nothing is instrumented.

- **Microsoft Entra ID**: service principals and managed identities with their sign-in logs; the OAuth consents people have granted to apps (an MCP client or agent acting for a user appears as an app with delegated permissions such as Mail.Read or Files.ReadWrite.All); and Entra's own agent identities where you use them. Apps granted broad permissions by individual users, not an administrator, are called out.
- **Okta**: OAuth apps and their grants, API service integrations, and the system log's token grants.
- **MCP authorisation**: MCP servers that follow the protocol's authorisation rules use OAuth, and MCP clients can register themselves dynamically. The identity provider's or gateway's record of those registrations lists each client that connected to each server.

### 3. Network and gateway logs

- **MCP and AI gateways** (Kong, Cloudflare, a dedicated MCP gateway) log which clients reached which MCP servers and tools. Their logs, or their APIs, are read directly.
- **Web proxies and secure web gateways** (Zscaler, Netskope, Cloudflare Gateway): MCP over HTTP has a recognisable shape (JSON-RPC, an `initialize` call, streamed responses), and calls to AI providers' APIs have known addresses. Which machines and users reached them shows agents nobody registered.
- **SIEM**: the same events, if they already reach Splunk or Sentinel, through a saved search sent as alerts ([INTEGRATIONS.md](INTEGRATIONS.md#alerts-in)).

### 4. The probe and code

- The **probe** reports local MCP servers and agent runtimes on servers: processes and listening ports that announce themselves as MCP, and MCP client configuration files (names and commands only, never their secrets).
- **Code repositories** (GitHub, GitLab, Azure DevOps): MCP server and agent projects, and MCP client configurations committed to repositories.
- **SaaS admin APIs**: agents switched on inside SaaS products, where the product reports them.

## What becomes a finding

| Finding | Severity |
| --- | --- |
| An AI agent or MCP server in use that is **not approved** | High if it can reach C1 or C2 systems or special category data; otherwise medium |
| Anything in use with approval **unknown** for more than 30 days | Medium |
| Anything **not approved** still seen in use (any type: a server, a SaaS app, a database) | High |
| An MCP server offering tools that **change data**, used by an agent that is not approved | High |
| An agent signing in with **broad delegated permissions** consented by one user | Medium |
| An agent or MCP server with **no owner** | Medium |
| An approved agent using an MCP server or model that is **not** approved | Medium |

Each finding carries what depends on the systems involved, as every finding does ([INTENT_GRAPH.md](INTENT_GRAPH.md)), goes to webhooks, chat and tickets ([INTEGRATIONS.md](INTEGRATIONS.md)), and clears when the item is approved, removed or no longer seen.

## Questions it answers

On the Ask page and through the MCP server:

- Which AI agents can reach special category data, and are they approved?
- What would stop if this MCP server went down, and who uses it?
- Which MCP servers offer tools that write to our clinical systems?
- Which agents have we never approved, and where were they seen?
- Who consented to this agent's access, and when?

## Privacy and what is not collected

- **No prompts, answers or content.** Trace attributes that carry prompt or response text (`gen_ai.input.messages`, `gen_ai.output.messages` and the like) are never read or stored; only names, identifiers, models, tools and counts.
- **No secrets.** MCP client configurations can hold API keys: the probe reads names and commands, never environment values or tokens.
- **People.** Which person runs or consented to an agent is recorded only as it is for any other application's owner or user, and is covered by the same roles and audit log.

## Limits

- Discovery finds what leaves a trace. An agent on a laptop off the network, using a personal account and no company identity, is invisible to all of these; device management and web gateway sources narrow that gap.
- Telemetry depends on the agent or library emitting the conventions; many do, not all.
- The conventions and MCP itself are young and change: the readers are versioned and tested against recorded examples, and will need updating as they do.
