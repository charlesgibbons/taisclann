# What every cloud's Kubernetes set-up installs once its cluster exists:
# Traefik (ingress), cert-manager (Let's Encrypt certificates), the cluster
# extras (certificate issuer; on AWS, a snapshot-tagged storage class) and
# Taisclann itself. The calling module configures the helm provider.

terraform {
  required_version = ">= 1.8"
  required_providers {
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.17"
    }
  }
}

variable "cloud" {
  description = "civo, aws, gcp, azure or ovh: picks deploy/helm/taisclann/values-<cloud>.yaml."
  type        = string
  validation {
    condition     = contains(["civo", "aws", "gcp", "azure", "ovh"], var.cloud)
    error_message = "cloud must be civo, aws, gcp, azure or ovh."
  }
}

variable "domain" {
  type = string
}

variable "acme_email" {
  type = string
}

variable "image" {
  description = "The Taisclann image, repository:tag."
  type        = string
}

variable "registry_username" {
  type    = string
  default = ""
}

variable "registry_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "traefik_service_annotations" {
  description = "Annotations for Traefik's load balancer service, for the cloud's load balancer."
  type        = map(string)
  default     = {}
}

variable "traefik_chart_version" {
  description = "Traefik's Helm chart version; null for the latest. Pin it once installed."
  type        = string
  default     = null
}

variable "cert_manager_chart_version" {
  description = "cert-manager's Helm chart version."
  type        = string
  default     = "v1.16.2"
}

variable "lets_encrypt_staging" {
  description = "Use Let's Encrypt's staging server (untrusted certificates, no rate limits) while trying things out."
  type        = bool
  default     = false
}

variable "taisclann_values" {
  description = "Extra values for the Taisclann chart, as YAML."
  type        = string
  default     = ""
}

locals {
  charts      = "${path.module}/../../../helm"
  image_parts = split(":", var.image)
  image_tag   = element(local.image_parts, length(local.image_parts) - 1)
  image_repo  = join(":", slice(local.image_parts, 0, length(local.image_parts) - 1))
}

resource "helm_release" "traefik" {
  name             = "traefik"
  repository       = "https://traefik.github.io/charts"
  chart            = "traefik"
  version          = var.traefik_chart_version
  namespace        = "traefik"
  create_namespace = true
  values = [yamlencode({
    ingressClass = { enabled = true, isDefaultClass = true }
    service      = { annotations = var.traefik_service_annotations }
  })]
}

resource "helm_release" "cert_manager" {
  name             = "cert-manager"
  repository       = "https://charts.jetstack.io"
  chart            = "cert-manager"
  version          = var.cert_manager_chart_version
  namespace        = "cert-manager"
  create_namespace = true
  values = [yamlencode({
    crds   = { enabled = true }
    global = { leaderElection = { namespace = "cert-manager" } } # GKE Autopilot allows no writes in kube-system
  })]
}

resource "helm_release" "extras" {
  name             = "taisclann-cluster-extras"
  chart            = "${local.charts}/cluster-extras"
  namespace        = "taisclann"
  create_namespace = true
  values = [yamlencode({
    acmeEmail       = var.acme_email
    staging         = var.lets_encrypt_staging
    ingressClass    = "traefik"
    awsStorageClass = { enabled = var.cloud == "aws" }
  })]
  depends_on = [helm_release.cert_manager]
}

resource "helm_release" "taisclann" {
  name             = "taisclann"
  chart            = "${local.charts}/taisclann"
  namespace        = "taisclann"
  create_namespace = true
  timeout          = 900
  values = compact([
    file("${local.charts}/taisclann/values-${var.cloud}.yaml"),
    yamlencode({
      publicUrl = "https://${var.domain}"
      image     = { repository = local.image_repo, tag = local.image_tag }
      imageCredentials = {
        registry = split("/", local.image_repo)[0]
        username = var.registry_username
      }
    }),
    var.taisclann_values,
  ])
  set_sensitive {
    name  = "imageCredentials.password"
    value = var.registry_password
  }
  depends_on = [helm_release.traefik, helm_release.extras]
}

output "next_steps" {
  value = <<-EOT
    1. Find the load balancer's address, and point ${var.domain} at it (an A record, or a CNAME on AWS):
         kubectl get service -n traefik traefik
    2. Back up the database key now, somewhere safe and separate from data backups:
         kubectl get secret -n taisclann taisclann-db-key -o jsonpath='{.data.db-key}' | base64 -d
    3. Open https://${var.domain} and complete set-up with the token from:
         kubectl get secret -n taisclann taisclann-setup-token -o jsonpath='{.data.setup-token}' | base64 -d
  EOT
}
