# Taisclann as a service

From 0.5.0 Taisclann can be run as a service for many customers. Each customer (a **tenant**) gets an instance of their own: its own database, its own key, its own hostname and, on Kubernetes, its own namespace. Nothing is shared between customers' instances except the code and a mirror of the public security feeds.

The **control plane** (`taisclann-control`) creates, suspends, upgrades and deletes those instances, and holds no customer data itself.

```
                        ┌─────────────── control plane (taisclann-control) ───────────────┐
 operators ──HTTPS──▶   │  register of tenants · health checks · feed mirror (KEV, EOL, NVD)│
                        └───┬───────────────┬────────────────────────┬──────────────────────┘
                            │ driver         │ key service             │ feeds (public data)
          ┌─────────────────┼────────────────┼─────────────────────────┼──────────────┐
          ▼                 ▼                ▼                         ▼              ▼
   ┌─ taisclann-acme ─┐ ┌─ taisclann-pets ─┐      Vault Transit / AWS KMS
   │ instance + disk  │ │ instance + disk  │      one key-encryption key per tenant
   │ key: acme's      │ │ key: pets'       │
   └──────────────────┘ └──────────────────┘
   namespace / network per tenant; no route between them
```

## Why one instance per customer

Customers trust Taisclann with a map of their estate: what is unpatched, what depends on what, where special category data lives. A shared database with a tenant column on every row would put that map one forgotten filter away from another customer. Separate instances mean isolation does not depend on every query being right:

| What | How customers are kept apart |
|---|---|
| Data | One database file per customer, encrypted with its own key |
| Keys | One key-encryption key per customer at the key service; the database key is only ever stored wrapped by it |
| Compute | One container or pod per customer, read-only, non-root, no capabilities |
| Network | One Docker network or Kubernetes namespace per customer; a network policy lets in only the ingress controller and the control plane, and lets the instance reach nothing else inside the cluster |
| Identity | Users, roles, sign-in providers, API tokens, collectors and probes all live in that customer's database |
| Deletion | Destroying one key makes that customer's database and every backup of it unreadable (crypto-shredding) |

The cost is one small process per customer (about 150 MB of memory when idle). A shared "pool" model may come later for very small customers; it would need every query scoped by tenant, and is not built.

## What each instance knows about being a tenant

An instance started with `TAISCLANN_TENANT_ID` adds a second line of defence against mistakes such as a collector pointed at the wrong address or a DNS record moved:

- Every answer carries a `Taisclann-Tenant` header, and `/api/health` names the tenant.
- A request that names another tenant in `Taisclann-Tenant` is refused with 421, before sign-in.
- API tokens start `tc_<tenant>.` and are refused by every other instance before any lookup.
- Collectors and probes learn their tenant when they join, send it on every request, and stop if an instance answers as another tenant.
- Webhook payloads carry the tenant (as a CloudEvents extension attribute in that format).

## Keys: envelope encryption and crypto-shredding

Each instance's database is encrypted with a random data key. The control plane makes a key-encryption key for the customer at the key service, wraps the data key with it, and gives the instance only the wrapped key. At start-up the instance asks the key service to unwrap it, opens the database, and forgets the key.

| `TAISCLANN_KEY_PROVIDER` | Key service | Instance needs | Deleting a tenant |
|---|---|---|---|
| `file` | Key files in a folder (`TAISCLANN_KEY_DIR`), AES-256-GCM | Its own key file only | The file is overwritten and removed |
| `vault` | HashiCorp Vault or OpenBao Transit (`VAULT_ADDR`; `VAULT_TOKEN` or `TAISCLANN_VAULT_K8S_ROLE` for Kubernetes sign-in; `TAISCLANN_VAULT_TRANSIT_MOUNT`) | `update` on `transit/decrypt/taisclann-<id>` | The Transit key is deleted, every version |
| `aws-kms` | AWS KMS (`AWS_REGION`; credentials from the environment, IAM roles for service accounts or EKS Pod Identity) | `kms:Decrypt` on its key, with the encryption context `taisclann=database` | The key is disabled at once and scheduled for deletion after 7 days, KMS's shortest wait |

The `file` provider is for one machine and for trying things out. In production use Vault or KMS, so keys never sit on the same disks as data and their deletion is assured.

A single organisation can use a key service too, without the control plane:

```
export TAISCLANN_KEY_PROVIDER=vault VAULT_ADDR=https://vault.example.org:8200 VAULT_TOKEN=...
taisclann key create taisclann-main                      # prints the reference
printf %s "$OLD_DB_KEY" | taisclann key wrap taisclann-main   # prints the wrapped key
```

Then set `TAISCLANN_KEY_PROVIDER`, `TAISCLANN_KEY_REF` and `TAISCLANN_DB_KEY_WRAPPED` (or `_FILE`) in place of `TAISCLANN_DB_KEY`. The database itself does not change.

## Modules

Taisclann's API is built from components. Apart from the core (sign-in, the register, reports and administration), each can be turned off with `TAISCLANN_MODULES_OFF`, for a smaller attack surface or a plan that does not include it:

| Module | What it is | Needs |
|---|---|---|
| `discovery` | The review queue and the ingest API | |
| `connections` | Connections to sources, tests, runs, spreadsheet imports | discovery |
| `collectors` | Collector agents | connections |
| `agents` | Probes on servers | discovery |
| `deployments` | Pushing probes out over SSH or WinRM | agents, collectors |
| `intel` | Public security feeds | |
| `transfer` | Exports and JSON import | |
| `packs` | Starter packs | |
| `webhooks` | Webhooks | |
| `mcp` | The MCP server for AI assistants | |

A module that is off answers 404, does no background work, and is hidden in the web app. Taisclann refuses to start if a module that stays on needs one that is off.

## The control plane

```
taisclann-control new-token          # an operators' token, and the hash to configure
taisclann-control serve
```

| Variable | Default | Meaning |
|---|---|---|
| `TAISCLANN_CONTROL_TOKEN_HASH` | *(required)* | SHA-256 of the operators' token (from `new-token`). `TAISCLANN_CONTROL_TOKEN` works too |
| `TAISCLANN_CONTROL_DB_KEY` | *(required)* | Key for the control plane's own encrypted register |
| `TAISCLANN_CONTROL_DATA_DIR` | `/data` in the image | The register and state |
| `TAISCLANN_KEY_PROVIDER` | *(required)* | `file`, `vault` or `aws-kms`, with that provider's settings (above) |
| `TAISCLANN_CONTROL_DRIVER` | `docker` | `docker`, `helm`, or `process` (development only) |
| `TAISCLANN_CONTROL_BASE_DOMAIN` | | Tenants' hostnames are `<id>.<this>` unless given |
| `TAISCLANN_CONTROL_IMAGE` / `_VERSION` | `ghcr.io/charlesgibbons/taisclann`, this version | What new tenants run |
| `TAISCLANN_CONTROL_INSTANCE_ENV` | | JSON object of settings for every instance (the key service's address, say) |
| `TAISCLANN_CONTROL_ADDR` | `:9443` | The operators' API (HTTPS) |
| `TAISCLANN_CONTROL_FEED_ADDR` | | Serve the feed mirror here (plain HTTP, inside the cluster only), such as `:9080` |
| `TAISCLANN_CONTROL_FEED_MIRROR_URL` | | The mirror's address as instances reach it; given to them as `TAISCLANN_FEED_MIRROR` |
| `TAISCLANN_CONTROL_NVD_API_KEY` | | The NVD API key the mirror uses for everyone |
| `TAISCLANN_CONTROL_HEALTH_EVERY` | `1m` | How often instances are checked |

Docker driver: `TAISCLANN_CONTROL_BASE_PORT` (8601; each tenant gets the next free port on 127.0.0.1, for a reverse proxy to route by hostname), `TAISCLANN_KEY_DIR`, `TAISCLANN_CONTROL_DOCKER_HEALTH_HOST`.

Helm driver: `TAISCLANN_CONTROL_HELM_CHART`, `TAISCLANN_CONTROL_HELM_VALUES` (your values for every release: ingress, storage class, resources), `TAISCLANN_CONTROL_INGRESS_NAMESPACE`, `TAISCLANN_CONTROL_NAMESPACE`, `TAISCLANN_CONTROL_CLUSTER_CIDRS` (the pod and service ranges tenants may not reach), `TAISCLANN_CONTROL_SERVICE_ACCOUNT_ANNOTATIONS` (JSON; `{{id}}` becomes the tenant ID, for an IAM role per tenant).

### Operating tenants

With `TAISCLANN_CONTROL_URL` and `TAISCLANN_CONTROL_TOKEN` set:

```
taisclann-control create acme-health "Acme Health NHS Trust" acme.taisclann.example.org it@acme.example
taisclann-control tenants
taisclann-control show acme-health          # the tenant and its history
taisclann-control suspend acme-health       # stop it; data and key stay
taisclann-control resume acme-health
taisclann-control upgrade acme-health 0.5.1 # Taisclann upgrades its database as it starts
taisclann-control delete acme-health --confirm acme-health
```

`create` prints a set-up token once: the customer's first administrator needs it to finish the set-up wizard. The same operations are an API: see the comment at the top of `backend/internal/control/api.go`.

Deleting a tenant destroys its key first, then removes its instance and volume. If removal fails the data is already unreadable, and `delete` can be run again. Tenant IDs are never reused, because they appear in token prefixes and key names.

Every change is recorded in the tenant's history with the operator's name (`X-Operator`, or `$USER` from the command line).

### Health

Every minute the control plane asks each active instance for `/api/health`, and marks it unhealthy if it does not answer, or answers as another tenant (a misrouted hostname or a mixed-up volume).

### The feed mirror

Instances given `TAISCLANN_FEED_MIRROR` read CISA KEV, endoflife.date and the NVD from the control plane, not from the internet. The mirror fetches each feed once for everyone, holds the NVD API key, spaces NVD requests to its rate limit, passes on only the query parameters Taisclann uses, and serves the last good copy when a source is down. It holds only public data, and does not record which instance asked for what.

## Trying it on one machine

With Docker, after building both images (`docker build -t taisclann:local .` and `docker build --target control -t taisclann:control .`), `test/saas/smoke.sh` runs the whole life of two customers on your machine: it is what CI runs. To keep a set-up running instead:

```
mkdir -p ~/taisclann-saas/keys
docker run --rm taisclann:control new-token
export TAISCLANN_KEY_PROVIDER=file TAISCLANN_KEY_DIR=~/taisclann-saas/keys \
  TAISCLANN_CONTROL_DATA_DIR=~/taisclann-saas/control TAISCLANN_CONTROL_DB_KEY=$(docker run --rm taisclann:local gen-key) \
  TAISCLANN_CONTROL_TOKEN_HASH=<hash from new-token> TAISCLANN_CONTROL_IMAGE=taisclann TAISCLANN_CONTROL_VERSION=local \
  TAISCLANN_CONTROL_BASE_DOMAIN=localhost
```

The control plane needs the Docker socket, so on one machine it is simplest to run its binary directly (copied out of the image as `test/saas/smoke.sh` does) rather than in a container.

## Known limits

- The operators' API has one shared token. Operators' own accounts, with single sign-on, are planned.
- Backups are per instance (the volume's snapshots); restoring one needs its key to still exist.
- Moving a tenant between clusters is by backup and restore, by hand.
- There is no billing or self-service sign-up: operators create tenants.
