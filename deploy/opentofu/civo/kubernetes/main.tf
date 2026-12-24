# Taisclann on Civo Kubernetes (k3s). Civo's own Traefik is left out, so the
# one installed here (with a Civo load balancer) handles ingress. Civo has no
# scheduled volume snapshots: see deploy/README.md for backups.

locals {
  cloud                       = "civo"
  traefik_service_annotations = {}
}

resource "civo_network" "taisclann" {
  label = var.name
}

resource "civo_firewall" "taisclann" {
  name                 = var.name
  network_id           = civo_network.taisclann.id
  create_default_rules = false

  ingress_rule {
    label      = "kubernetes-api"
    protocol   = "tcp"
    port_range = "6443"
    cidr       = var.api_allowed_cidrs
    action     = "allow"
  }
  ingress_rule {
    label      = "web"
    protocol   = "tcp"
    port_range = "80"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
  ingress_rule {
    label      = "websecure"
    protocol   = "tcp"
    port_range = "443"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
}

resource "civo_kubernetes_cluster" "taisclann" {
  name         = var.name
  network_id   = civo_network.taisclann.id
  firewall_id  = civo_firewall.taisclann.id
  cluster_type = "k3s"
  # Leave out Civo's default Traefik: the module below installs its own.
  applications = "-traefik2-nodeport"

  pools {
    size       = var.node_size
    node_count = 1
  }
}

module "apps" {
  source                      = "../../modules/kubernetes-apps"
  cloud                       = local.cloud
  domain                      = var.domain
  acme_email                  = var.acme_email
  image                       = var.image
  registry_username           = var.registry_username
  registry_password           = var.registry_password
  lets_encrypt_staging        = var.lets_encrypt_staging
  traefik_service_annotations = local.traefik_service_annotations
  depends_on                  = [civo_kubernetes_cluster.taisclann]
}

output "next_steps" {
  value = module.apps.next_steps
}
