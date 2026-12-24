# Taisclann on OVHcloud Managed Kubernetes, with high-speed Cinder volumes.
# For backups, see deploy/README.md (volume snapshots or Velero).

locals {
  cloud                       = "ovh"
  traefik_service_annotations = {}
}

resource "ovh_cloud_project_kube" "taisclann" {
  service_name = var.project_id
  name         = var.name
  region       = var.region
}

resource "ovh_cloud_project_kube_nodepool" "default" {
  service_name  = var.project_id
  kube_id       = ovh_cloud_project_kube.taisclann.id
  name          = "default"
  flavor_name   = var.node_flavor
  desired_nodes = 1
  min_nodes     = 1
  max_nodes     = 2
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
  depends_on                  = [ovh_cloud_project_kube_nodepool.default]
}

output "next_steps" {
  value = module.apps.next_steps
}
