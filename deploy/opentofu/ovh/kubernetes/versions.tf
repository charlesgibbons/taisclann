terraform {
  required_version = ">= 1.8"
  required_providers {
    ovh = {
      source  = "ovh/ovh"
      version = "~> 1.6"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 2.17"
    }
  }
}

# Credentials come from the OVH_ENDPOINT, OVH_APPLICATION_KEY,
# OVH_APPLICATION_SECRET and OVH_CONSUMER_KEY environment variables.
provider "ovh" {}

provider "helm" {
  kubernetes {
    host                   = ovh_cloud_project_kube.taisclann.kubeconfig_attributes[0].host
    cluster_ca_certificate = base64decode(ovh_cloud_project_kube.taisclann.kubeconfig_attributes[0].cluster_ca_certificate)
    client_certificate     = base64decode(ovh_cloud_project_kube.taisclann.kubeconfig_attributes[0].client_certificate)
    client_key             = base64decode(ovh_cloud_project_kube.taisclann.kubeconfig_attributes[0].client_key)
  }
}
