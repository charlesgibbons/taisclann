terraform {
  required_version = ">= 1.8"
  required_providers {
    civo = {
      source  = "civo/civo"
      version = "~> 1.1"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.17"
    }
  }
}

# The API key comes from the CIVO_TOKEN environment variable.
provider "civo" {
  region = var.region
}

locals {
  kubeconfig = yamldecode(civo_kubernetes_cluster.taisclann.kubeconfig)
}

provider "helm" {
  kubernetes {
    host                   = local.kubeconfig.clusters[0].cluster.server
    cluster_ca_certificate = base64decode(local.kubeconfig.clusters[0].cluster["certificate-authority-data"])
    client_certificate     = base64decode(local.kubeconfig.users[0].user["client-certificate-data"])
    client_key             = base64decode(local.kubeconfig.users[0].user["client-key-data"])
  }
}
