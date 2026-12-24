# Taisclann on GKE Autopilot: Google runs the nodes, network policies are
# enforced (Dataplane V2), and Backup for GKE backs up Taisclann's namespace,
# volume included, every night.

locals {
  cloud                       = "gcp"
  traefik_service_annotations = {}
}

resource "google_project_service" "services" {
  for_each           = toset(["container.googleapis.com", "gkebackup.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

resource "google_container_cluster" "taisclann" {
  name                = var.name
  location            = var.region
  enable_autopilot    = true
  deletion_protection = var.deletion_protection

  release_channel {
    channel = "REGULAR"
  }
  addons_config {
    gke_backup_agent_config {
      enabled = true
    }
  }
  depends_on = [google_project_service.services]
}

resource "google_gke_backup_backup_plan" "nightly" {
  name     = "${var.name}-nightly"
  cluster  = google_container_cluster.taisclann.id
  location = var.region
  backup_config {
    include_volume_data = true
    include_secrets     = true # the database key: the backup is no use without it
    selected_namespaces {
      namespaces = ["taisclann"]
    }
  }
  backup_schedule {
    cron_schedule = "45 2 * * *"
  }
  retention_policy {
    backup_retain_days = 14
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
}

output "next_steps" {
  value = module.apps.next_steps
}
