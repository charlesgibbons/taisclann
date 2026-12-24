# Hosting Taisclann

Taisclann runs on **Civo, AWS, Google Cloud, Azure and OVHcloud**, in either of two ways:

| | Virtual machine | Kubernetes |
|---|---|---|
| What runs | One VM with Docker: Taisclann behind Caddy, which gets Let's Encrypt certificates | A cluster with Traefik and cert-manager, and Taisclann from the Helm chart |
| Good for | One organisation, low cost, simple to look after | Organisations that already run Kubernetes, or want collectors and other services in the cluster |
| Set up by | `deploy/opentofu/<cloud>/vm` | `deploy/opentofu/<cloud>/kubernetes`, or the chart on a cluster you already have |

Either way, Taisclann is **one container with its own block-storage disk**. Its database is one encrypted file that only one copy of Taisclann may write. So it never runs as several replicas, and its disk must be a block device: never a shared network file system (EFS, Azure Files, Filestore, NFS). Platforms without a persistent disk (Cloud Run, App Runner, Container Apps) cannot host it.

> These set-ups are checked in CI: the chart is linted, validated for every cloud and installed on a test cluster, and every OpenTofu set-up is validated. They have not yet been applied to real accounts on every cloud: try yours on a test account first, and tell us what you find.

## Before you start

- A **domain name** you can add DNS records to, such as `taisclann.example.org`.
- An account on the cloud, and credentials for OpenTofu: see [credentials/README.md](credentials/README.md).
- Docker on your machine. OpenTofu runs in a container: `make tofu …`.
- While the Taisclann image is private on GitHub, a GitHub token with `read:packages` (set `registry_username` and `registry_password`). Once the image is public, leave them out.

## Set up

```sh
cp deploy/opentofu/aws/vm/terraform.tfvars.example deploy/opentofu/aws/vm/terraform.tfvars
# edit terraform.tfvars: domain, email, SSH key...
make tofu CLOUD=aws ROUTE=vm ARGS=init
make tofu CLOUD=aws ROUTE=vm ARGS=plan
make tofu CLOUD=aws ROUTE=vm ARGS=apply
```

Use `ROUTE=kubernetes` for Kubernetes, and `CLOUD=civo|aws|gcp|azure|ovh`. When it finishes, OpenTofu prints the next steps:

1. **Point your domain at it.** A VM gives a fixed `public_ip`: add an A record. On Kubernetes, find the load balancer's address with `kubectl get service -n traefik traefik` and add an A record (a CNAME on AWS, which gives a host name). The certificate is issued once the name resolves.
2. **Back up the database key** somewhere safe and separate from data backups, such as a password manager or a vault. Without it, nobody can read the data.
   - VM: `ssh ubuntu@<ip> sudo cat /var/lib/taisclann/secrets/db_key`
   - Kubernetes: `kubectl get secret -n taisclann taisclann-db-key -o jsonpath='{.data.db-key}' | base64 -d`
3. **Open https://your-domain** and complete set-up. The wizard asks for the set-up token, so nobody else can claim a new instance first:
   - VM: `ssh ubuntu@<ip> sudo cat /var/lib/taisclann/secrets/setup_token`
   - Kubernetes: `kubectl get secret -n taisclann taisclann-setup-token -o jsonpath='{.data.setup-token}' | base64 -d`

For `kubectl`, get the cluster's credentials from the cloud's console or CLI, or from the OpenTofu state.

**Try it first with `lets_encrypt_staging = true`** (Kubernetes) to avoid Let's Encrypt's rate limits while you experiment.

### What each set-up makes

| Cloud | VM | Kubernetes |
|---|---|---|
| **Civo** (LON1) | Instance (`g3.small`), network and firewall, volume | k3s cluster (one `g4s.kube.medium` node), network and firewall |
| **AWS** (eu-west-2) | EC2 (`t3.small`) in the default VPC, security group, Elastic IP, encrypted gp3 volume, nightly snapshots | VPC with one NAT gateway, EKS with one managed node group, EBS CSI driver, network policies, nightly snapshots |
| **Google Cloud** (europe-west2) | VM (`e2-small`), static IP, firewall rules, balanced disk, nightly snapshot schedule | GKE Autopilot with Backup for GKE (nightly) |
| **Azure** (uksouth) | VM (`Standard_B2s`), network, NSG, static IP, premium SSD data disk | AKS with one node pool, Azure CNI and network policies |
| **OVHcloud** (UK1) | Instance (`d2-4`), security group, high-speed volume | Managed Kubernetes with one `b3-8` node |

Sizes and regions are variables: see each set-up's `variables.tf`. The defaults are London regions.

## Backups

**The database key and the data are backed up separately.** The data is encrypted, so a backup is useless without the key, and the key must never be lost.

On a VM, Taisclann copies its database every night at 02:17 to `/var/lib/taisclann/backups` on the data disk, keeping a week. It stops for the few seconds the copy takes. The data disk also holds the key, so a snapshot of it is a complete restore point. Then, per cloud:

| Cloud | VM | Kubernetes |
|---|---|---|
| AWS | Nightly EBS snapshots of the data disk, kept 14 days (Data Lifecycle Manager) | The same, for Taisclann's volume (its storage class tags it) |
| Google Cloud | Nightly disk snapshots, kept 14 days | Backup for GKE, nightly, kept 14 days, volume and secrets included |
| Azure | Add the data disk to an **Azure Backup** vault (Disk Backup) | Turn on **AKS Backup** with a Backup vault |
| Civo | Copy `/var/lib/taisclann/backups` off the machine (`rsync` or object storage); Civo has no scheduled volume snapshots | Use **Velero** with Civo object storage |
| OVHcloud | Take **volume snapshots** or **instance backups** on a schedule, or copy the backups to Object Storage | Use **Velero** with OVHcloud Object Storage |

Kubernetes snapshots are taken while Taisclann is running. The database recovers from them as it would from a power cut, losing at most the last moments of writes. For a copy taken at rest, scale the StatefulSet to 0 first.

To restore a VM: attach a disk made from a snapshot as the data disk (or copy a backup's `taisclann.duckdb*` files into `/var/lib/taisclann/data` while Taisclann is stopped), with the same `db_key`.

## Upgrades

- **VM:** `ssh` in, change the image tag in `/opt/taisclann/docker-compose.yml`, then `cd /opt/taisclann && sudo docker compose pull && sudo docker compose up -d`. (Changing `image` in OpenTofu does not change a running machine, so that a typo cannot replace the server.)
- **Kubernetes:** change `image` in `terraform.tfvars` and apply, or `helm upgrade` with the new chart version.

Read the release notes first. A minor version (0.x) can need action.

## Security notes

- **OpenTofu state holds secrets:** cluster credentials, and the GitHub token if you set one. Keep it in an encrypted remote backend (S3 with encryption, GCS or Azure Storage), not on a laptop, or use OpenTofu's state encryption.
- **The VM's start-up script** contains the GitHub token if you set one: anyone who can read the instance's metadata can read it. Make the image public, or use a token that can only read packages, and rotate it.
- **SSH** is closed unless you list addresses in `ssh_allowed_cidrs`. On Google Cloud, the `default` network's `default-allow-ssh` rule opens SSH to everyone: delete it, or use a network of your own.
- **Inside the cluster**, Taisclann serves HTTPS with its own self-signed certificate, and a network policy lets only Traefik (and its collector) reach it. Network policies need enforcing: the AWS, Google Cloud and Azure set-ups turn that on; Civo's k3s and OVHcloud's clusters enforce them by default.
- **The data disks** are protected from `tofu destroy` (`prevent_destroy`). To really delete one, remove that line first.

## The Helm chart on a cluster you already have

```sh
helm install taisclann deploy/helm/taisclann -n taisclann --create-namespace \
  --set publicUrl=https://taisclann.example.org \
  -f deploy/helm/taisclann/values-aws.yaml   # or your own values
```

It expects an ingress controller (Traefik by default; set `ingress.className=nginx` or annotate for another) and, for certificates, cert-manager with a ClusterIssuer (`ingress.tls.clusterIssuer`). See [helm/taisclann/values.yaml](helm/taisclann/values.yaml) for every setting: an existing key secret (recommended), single sign-on, a collector in the cluster (`collector.enabled`, with its join code in a secret) and more.
