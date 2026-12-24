# Cloud credentials

`make tofu` reads `deploy/credentials/<cloud>.env` and passes it to OpenTofu
in its container. These files are ignored by Git: never commit them. Use an
account or key that can only do what the set-up needs, and delete it when
you no longer need it.

| Cloud | File | What goes in it |
|---|---|---|
| Civo | `civo.env` | `CIVO_TOKEN=<API key>` (Settings → Profile → Security) |
| AWS | `aws.env` | `AWS_ACCESS_KEY_ID=…`, `AWS_SECRET_ACCESS_KEY=…` (and `AWS_SESSION_TOKEN=…` for temporary credentials, which are better) |
| Google Cloud | `gcp.env` and `gcp.json` | `GOOGLE_APPLICATION_CREDENTIALS=/credentials/gcp.json`, with a service account key saved as `gcp.json` |
| Azure | `azure.env` | `ARM_CLIENT_ID=…`, `ARM_CLIENT_SECRET=…`, `ARM_TENANT_ID=…` for a service principal with Contributor on the subscription |
| OVHcloud, VM | `ovh.env` | The `OS_*` lines from the project's OpenStack RC file (Public Cloud → Users & Roles), as `NAME=value` with no `export` |
| OVHcloud, Kubernetes | `ovh.env` | `OVH_ENDPOINT=ovh-eu`, `OVH_APPLICATION_KEY=…`, `OVH_APPLICATION_SECRET=…`, `OVH_CONSUMER_KEY=…` (from https://api.ovh.com/createToken, with access to `/cloud/project/*`) |

An env file holds `NAME=value` lines only: no `export`, and no quotation marks.
