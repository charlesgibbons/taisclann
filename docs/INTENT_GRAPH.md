# The intent graph

Most registers can tell you *what* a server is. The intent graph tells you **why it exists**: the applications that run on it, the services and parts of the organisation that use those applications, and the capabilities they deliver. From that, Taisclann can answer impact questions with reasons:

- *If `pacs-prd-db01` goes down, what stops, and who do I tell?*
- *What does PACS need to work, all the way down to the servers and suppliers?*
- *Which C1 applications depend on a server running Windows Server 2012?*
- *Which of Radiology's applications rest on something with an exploited vulnerability?*

Every answer comes with its **paths**, such as "pacs-prd-db01 runs PACS, which is used by Radiology, which is part of Clinical Support Services", so you can check the reasoning rather than trust a score.

No AI is involved. The graph is built from the register's records and relations, and the walks are ordinary graph traversals, so the same question always gives the same answer.

## How it is built

**Nodes** are every record in the register, of every type: servers, databases, applications, SaaS, interfaces, network devices, licences, suppliers, business capabilities, organisations and any types you add to the metamodel.

**Edges** are the register's relations. What matters is which way **trouble travels** along each kind of relation. If a server fails, the application that *runs on* it stops, so trouble goes from the server up to the application. If an application fails, the division it is *used by* loses it, so trouble goes from the application up to the division.

| Relation | Read as | Trouble travels |
| --- | --- | --- |
| `runs_on` | PACS *runs on* pacs-prd-db01 | from the server to the application |
| `hosted_in` | a server *is hosted in* a cloud account | from the account to the server |
| `depends_on` | PACS *depends on* RIS | from RIS to PACS |
| `connects_through` | an application *connects through* a firewall | from the firewall to the application |
| `authenticates_via` | an application *authenticates via* Entra ID | from Entra ID to the application |
| `licensed_by` | PACS *is licensed by* its study licence | from the licence to the application |
| `supported_by` | PACS *is supported by* Example Imaging Ltd | from the supplier to the application |
| `reads_from` | an interface *reads from* RIS | from RIS to the interface |
| `used_by` | PACS *is used by* Radiology | from the application to Radiology |
| `supports_capability` | PACS *supports* Diagnostics | from the application to the capability |
| `part_of` | Radiology *is part of* Clinical Support Services | from Radiology to the division |
| `sends_data_to` | an interface *sends data to* PACS | from the interface to PACS |
| `writes_to` | an application *writes to* a database | from the application to the database |

Relations not in this table (such as *owned by*, *deployed in*, *resolves to*, *builds*, *member of* and *backed up by*) say something true about the estate but carry no impact, so the walks do not follow them.

So each relation gives two directions:

- **up**: from a record to what it affects (what depends on it);
- **down**: from a record to what it needs.

**Where the walk upwards stops.** Business capabilities and organisations are what records are ultimately *for*. A walk upwards ends at the top of their trees: the trust at the top of the organisation tree, or the level 1 capability.

The graph is read from the register each time a question is asked, so an answer always reflects the register as it is now, including changes approved a moment ago. An estate of tens of thousands of records loads in well under a second.

## Walking it

Both walks are breadth first and follow up to **8 hops** by default (up to 12 when asked through the API or MCP). Each record is visited once, by the first shortest route that reaches it, so a loop in the relations cannot make a walk run forever.

### Impact: what depends on a record

Walking **up** from a record collects everything it reaches and sorts it:

| In the answer | What it holds |
| --- | --- |
| `applications` | Applications and SaaS that depend on it, directly or through others |
| `capabilities` | Business capabilities those applications support |
| `organisations` | Parts of the organisation that use them, up to the top of the tree |
| `other` | Anything else on the way: databases, interfaces, servers |
| `paths` | One path to each place the walk ends (a capability or organisation it goes no further from), at most 25. Each step names the record and how it joins the one before |
| `highestCriticality` | The highest criticality (C1 to C4) of the record and of the applications and other records that depend on it |
| `specialCategoryData` | True if any of them holds special category data (`dataClassification` is *Special category*) |
| `owners` | Business, technical, data and information asset owners of the record and of what depends on it: the people to tell |
| `stake` | A score from 0 to 10 of how much rests on it (below) |

**The stake score** is simple on purpose, so anyone can work it out by hand:

- 2 points for each step of the highest criticality: C1 is 8, C2 is 6, C3 is 4, C4 is 2, none is 0;
- 1 more if special category data is involved;
- 1 more if five or more applications depend on it;
- at most 10.

A server under PACS (C1, special category data) scores 9. A test server that nothing depends on scores 0, however serious its findings.

### Dependencies: what a record needs

Walking **down** from a record lists everything it needs, down to servers, networks, licences and suppliers, with a path to each record at the bottom (one that needs nothing further), at most 25.

### Needs one of: redundancy

An application on two load-balanced web servers does not stop when one of them fails. To say so, give the relations the same **redundancy group**: on the fact sheet's Relations, choose *redundant?* beside each (or set `redundancyGroup` on `POST` or `PUT /api/relations`). Relations of one type from one record in the same group mean it needs **one of** them.

- Walking up from one member, the record that needs one of them is **at risk**, not affected: it keeps working on the others, but with no spare. It is listed under *At risk if this fails*, and is not counted in the affected applications or the stake (a record with only things at risk scores 1).
- Walking down, *What it needs* lists each group: "Patient Portal needs one of portal-web-01 or portal-web-02 (web)".
- A group with only one member left is no redundancy: that member's loss affects the record again.
- Only relations that say what a record needs can be grouped: runs on, hosted in, depends on, connects through, authenticates via, licensed by, supported by and reads from.

The MCP server's and the Ask page's answers carry the same `atRisk` and `oneOf` lists.

## A worked example

The *Example Acute Trust* starter pack ([PACKS.md](PACKS.md)) includes a PACS database server on Windows Server 2012 R2, out of support. Its records and relations, in part:

```
PACS               runs on                 pacs-prd-db01
PACS index database runs on                pacs-prd-db01
PACS               is used by              Radiology, Medicine and Emergency Care, Surgery and Critical Care
PACS               supports                Diagnostics
Diagnostics        is part of              Patient care
Radiology          is part of              Clinical Support Services
Clinical Support Services  is part of      Clinical Services
Clinical Services  is part of              Example NHS Trust
```

**Impact of `pacs-prd-db01`.** Walking up:

1. The server reaches PACS (*runs on*) and the PACS index database (*runs on*).
2. PACS reaches Radiology and the other divisions that use it (*used by*), and Diagnostics (*supports*).
3. Radiology reaches Clinical Support Services, then Clinical Services, then Example NHS Trust (*part of*). Diagnostics reaches Patient care.

The answer:

- **Applications:** PACS.
- **Capabilities:** Diagnostics, Patient care.
- **Organisations:** Radiology, Clinical Support Services, Clinical Services, Example NHS Trust and the other divisions using PACS.
- **Highest criticality:** C1 Business critical. **Special category data:** yes. **Stake:** 9 out of 10.
- **Owners:** the Radiology Services Manager, the Infrastructure Team, the Divisional Director for Clinical Support.
- **Other:** the PACS index database.
- **Paths**, one to each place the walk ends:
  - `pacs-prd-db01` → runs → `PACS` → is used by → `Surgery and Critical Care` → is part of → `Clinical Services` → is part of → `Example NHS Trust`
  - `pacs-prd-db01` → runs → `PACS` → is used by → `Radiology` → is part of → `Clinical Support Services`
  - `pacs-prd-db01` → runs → `PACS` → is used by → `Medicine and Emergency Care`
  - `pacs-prd-db01` → runs → `PACS` → supports → `Diagnostics` → is part of → `Patient care`

Each record appears once, reached by its first route. Clinical Services was reached through Surgery and Critical Care, so the paths through Radiology and through Medicine and Emergency Care stop where they meet it: together, the paths cover every service, division and capability at stake without repeating the top of the tree.

So the finding "Windows Server 2012 R2 is out of support" on that server is not just one more patching item. It is ranked near the top of the Findings page, because the trust's diagnostic imaging rests on it.

## Asking it questions

The same graph answers questions wherever they are asked.

| Where | What you get |
| --- | --- |
| **A fact sheet's Intent panel** | *What depends on it* (with the stake and *Why it exists*, the paths) and *What it needs* |
| **The Ask page** | Questions in plain words with forms: what depends on a record, what it needs, explain it, who owns it, risks ranked by stake, a part of the organisation, and the estate-wide query |
| **The API** | `GET /api/intent/{type}/{id}` gives `impact` and `dependencies`; `GET /api/ask` and `POST /api/ask/{tool}` run the Ask questions ([API.md](API.md)) |
| **The MCP server** | The same questions as tools for AI assistants: `impact`, `depends_on`, `explain`, `who_owns`, `findings`, `organisation`, `estate_query` ([MCP.md](MCP.md)) |

For example:

```sh
curl -sH "Authorization: Bearer $TOKEN" https://taisclann.example.org/api/intent/server/<id>
```

### Questions across the whole estate

`estate_query` turns the walk round. Instead of starting from one record, it finds every record that matches conditions (or has an open finding), walks **up** from each, and lists what depends on them, with the path that explains each answer:

```json
POST /api/ask/estate_query
{
  "find": "application",
  "criticality": ["C1"],
  "dependsOnType": "server",
  "where": [
    {"field": "os", "op": "contains", "value": "Windows Server"},
    {"field": "osVersion", "op": "startsWith", "value": "2012"}
  ],
  "organisation": "Clinical Support Services"
}
```

*"Which C1 applications, relied on by Clinical Support Services or a part of it, depend on a server running Windows Server 2012?"* Each answer names the application and *because*: the servers it rests on, with the path from each.

Other examples:

| Question | Arguments |
| --- | --- |
| Which applications depend on anything with an exploited vulnerability? | `"finding": "kev-exploited"` (needs findings:read) |
| Which divisions rely on a database that is not encrypted at rest? | `"find": "organisation", "dependsOnType": "database", "where": [{"field": "encryptedAtRest", "op": "notEquals", "value": "Yes"}]` |
| Which capabilities depend on a supplier whose contract we are reviewing? | `"find": "business_capability", "dependsOnType": "provider", "where": [{"field": "name", "op": "equals", "value": "Example Imaging Ltd"}]` |
| Which C1 and C2 applications depend on servers with no technical owner? | `"criticality": ["C1", "C2"], "dependsOnType": "server", "where": [{"field": "technicalOwner", "op": "empty"}]` |

Conditions are `equals`, `notEquals`, `contains`, `startsWith`, `matches` (a regular expression), `empty` and `notEmpty`, and all must hold.

## What else uses it

Impact is worked out wherever Taisclann needs to say what is at stake:

- **Findings** are ranked by stake, then severity, and each carries its impact ([SECURITY_DATA.md](SECURITY_DATA.md)).
- **Events** sent to webhooks and integrations carry the impact of the record they are about, so a Teams card or ServiceNow ticket names the services at risk ([WEBHOOKS.md](WEBHOOKS.md), [INTEGRATIONS.md](INTEGRATIONS.md)).
- **PagerDuty** raises a finding as `critical` when its stake is 7 or more.
- **Alerts in** from Splunk, Sentinel or monitoring become findings ranked by what depends on the server they name.
- **The Splunk asset lookup** sets each asset's priority from the highest criticality of what depends on it.
- **Recent changes** on a new finding cover the record and what it needs, walking **down** three levels, so the change that probably caused the trouble is in front of you.

## Getting good answers

The graph is only as good as the register. These matter most:

- **Relations from the bottom to the top.** Servers to applications (*runs on*), applications to the organisation (*used by*) and to capabilities (*supports*), and organisations to their parents (*part of*, which the organisation tree sets for you). A server with no relations has no impact, so it ranks at the bottom whatever is really on it. Discovery and the probe propose many of these relations; the rest come from people, imports and starter packs.
- **Criticality on applications** (C1 to C4), which drives the stake more than anything else.
- **Data classification**, so special category data is noticed.
- **Owners**, so an answer says who to tell.

The **Findings** page helps find the gaps: C1 applications without a business and technical owner, important applications with no organisation recorded, and applications with no relations at all are findings too.

## Limits

- **No redundancy.** If PACS runs on two servers, the graph does not know that either can carry it alone. Each server shows PACS in its impact, so the impact of losing one is overstated rather than missed.
- **One path per place the walk ends.** A record reached by several routes is shown once, by the first shortest route, and paths stop where they meet a record already reached; at most 25 paths are listed (`truncatedPaths` says when there were more).
- **Depth.** Walks stop after 8 hops by default. In most estates the top of the organisation tree is well within that; raise `depth` (to 12) if yours is deeper.
- **Relations only.** Shared infrastructure that is not recorded as a relation (a SAN, a hypervisor cluster) is invisible until it is. Record it as a network device, server or other record with *runs on*, *hosted in* or *depends on*, and its impact appears.
- **Permissions.** Impact is shown to anyone who can read the register. Findings in answers are shown only to those with findings:read.
