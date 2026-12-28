# Architecture

```
 Browser (React SPA) ──HTTPS──▶ taisclann (Go, net/http)
                                  │  middleware: recover → log → security headers → origin check → session + CSRF
                                  │  handlers:  setup · auth/OIDC · fact sheets · relations · graph · naming
                                  │             findings · import/export · users/roles/audit · settings · /scim/v2 (reserved)
                                  ▼
                           store.Store interface
                            ├─ DuckDB   (encrypted file, AES-256-GCM)  ← production
                            └─ Memory   (tests and demos only)
```

## Components

The API is built from components (`backend/internal/api/modules.go`). The core (sign-in, the register, reports, administration) is always there; each optional module (discovery, connections, collectors, agents, deployments, intel, transfer, packs, webhooks, mcp) declares its routes in its own file, can be turned off with `TAISCLANN_MODULES_OFF`, and reaches others only through the store and the server's shared helpers.

Around the server: `internal/keys` (key services for envelope encryption), `internal/awssig` (AWS request signing, shared by the AWS adapter and KMS), and `internal/control` with `cmd/taisclann-control`, the control plane that runs one instance per customer ([SAAS.md](SAAS.md)).

## Document model

Everything, including users, roles, sessions, the audit log and the metamodel, is a **document** in one table:

```sql
documents(collection, id, data JSON, version, created_at, updated_at, created_by, updated_by)
PRIMARY KEY (collection, id)
```

- **Fact sheets** live in a collection named after their type (`application`, `server`, …). The `data` is free-form JSON. The only rule is a non-empty `name`, plus attribute keys that start with a letter.
- **Relations** live in `relation`: `{fromType, from, toType, to, type, description}`.
- **System collections** start with an underscore (`_user`, `_role`, `_session`, `_audit`, `_setting`, `_factsheet_type`, `_relation_type`, `_oidc_state`). The generic fact sheet API refuses them.
- **Optimistic concurrency:** every update can pass the `version` it read. A stale version gets `409 Conflict` instead of silently overwriting someone else's change.

DuckDB's JSON functions (`json_extract_string`) handle filtering and sorting on any attribute without a schema. Values are always bound parameters, and field names are validated against `^[A-Za-z][A-Za-z0-9_]{0,63}$` before being placed in JSON paths.

## The metamodel

Fact sheet types and relation types are documents too (`_factsheet_type`, `_relation_type`). They drive forms, facets, colours, completeness scores and the graph legend. Changing them never touches existing documents. The starter metamodel is in `backend/internal/model/metamodel.go`.

## Graph

`internal/graph` builds either the whole-estate graph (filtered by type and relation, capped at 1,500 nodes in the UI) or a breadth-first neighbourhood of a root fact sheet to a chosen depth and direction. The front end renders it with Cytoscape.js (layered dagre, force-directed, concentric and tree layouts).

## Lifecycle and reports

Lifecycle types (applications, SaaS, databases, servers and network devices) carry a start date for each phase: Plan, Phase in, Active, Phase out and End of life. The phase on any date is the latest phase whose date has passed. End of life is final, and a server's or device's support end date stands in for a missing end-of-life date. The stored `lifecycle` status is recalculated on every save, at start-up and every six hours, so lists and filters agree with the roadmap.

`internal/reports` builds the four reports:

- **Capability map:** the capability tree (from "is part of" between capabilities), with the applications that support each capability rolled up to its parents.
- **Application × organisation:** "is used by" and "is owned by" relations, optionally rolled up the organisation hierarchy.
- **Roadmap:** each fact sheet's phases clipped to the chosen window.
- **Technology risk:** technology by phase at the start of each quarter, and the applications whose dependencies are at end of life. Dependencies are followed up to three steps along runs on, hosted in, reads from, writes to, depends on and connects through.

## Discovery

```
 source system ──read-only──▶ collector container ──Bearer token (ingest:write)──▶ /api/ingest/{source}
                                                                                         │
        _discovered records (pending ▸ approved / rejected)  ◀───────────────────────────┘
                 │ reviewer approves (create or link)
                 ▼
        fact sheet  +  _provenance (per field: manual / import / discovered:<source>)
```

Identity is `source + type + key`. Approved records update their fact sheet on later runs, field by field: empty fields and fields discovery set are updated, while fields a person set become changes to review unless the source is trusted for them. Relations reported by a source are created once both ends are approved. A complete run that sees under 70% of the previous run's items is marked suspect and flags nothing as missing.

The pieces:

- `internal/adapter` is the SDK: the `Adapter` interface, manifests (which drive the set-up wizard's forms), configuration, and the mapping language shared by the file, REST and Steampipe adapters.
- `internal/adapters` holds the built-in adapters: Entra ID, Cartography, file (CSV, JSON, YAML), REST and Steampipe.
- `internal/collector` runs adapters: as a joined **agent** (keys, signed sign-in, configuration long-poll, scheduling, tests, run reports) or **standalone** from a configuration file. It ships as the `taisclann-collector` binary in the same image.
- `internal/seal` encrypts connection secrets to a collector's P-256 key; the browser does the same with WebCrypto (`frontend/src/seal.ts`).
- `internal/adaptertest` is the shared end-to-end harness every adapter's tests use.

Connections are stored in `_ingest_source` (one document per source, whatever set it up), runs in `_run` (the last 50 per connection), collectors in `_collector` and wizard tests in `_conn_test` (kept for a day). Uploaded files run inside Taisclann; everything else runs on a collector, which only connects out.

```
 browser ── settings + secrets sealed to the collector ──▶ Taisclann ◀── long-poll (15-minute token) ── collector ── read-only ──▶ source
                                                              ▲                                            │
                                                              └──────────── items, run reports ────────────┘
```

## Findings

`internal/analysis` defines an `Analyser` interface. The built-in `Hygiene` analyser checks the register itself. Future analysers (TLS, vulnerability and exposure scanning) will implement the same interface, and their findings will appear on the same page.

## Front end

Vite builds the React app into static files that the Go server serves, with fingerprinted assets cached for a year. Routes:

| Path | Page |
|---|---|
| `/setup` | First-run wizard (only while no users exist) |
| `/` | Dashboard |
| `/inventory/:type` | Fact sheet list with search, facets, sorting and completeness |
| `/fs/:type/:id` | Fact sheet: overview, relations, dependency graph, raw JSON, history |
| `/graph` | Graph explorer |
| `/reports` | Capability map, application × organisation matrix, lifecycle roadmap, technology risk |
| `/environments` | Environments, DNS records and the named-server wizard |
| `/add` | Set up & add hub |
| `/findings`, `/import`, `/export` | Data tools |
| `/admin/*` | Users, roles, metamodel, audit log, settings |
