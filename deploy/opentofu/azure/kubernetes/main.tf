# Taisclann on AKS: one node pool, Azure CNI with Azure network policies, and
# Azure managed disks. For backups, turn on AKS Backup with a Backup vault
# (see deploy/README.md).

locals {
  cloud = "azure"
  # Azure's load balancer probes ports with HTTP by default, and Traefik
  # answers 404 on "/": probe with TCP instead.
  traefik_service_annotations = {
    "service.beta.kubernetes.io/port_80_health-probe_protocol"  = "Tcp"
    "service.beta.kubernetes.io/port_443_health-probe_protocol" = "Tcp"
  }
}

resource "azurerm_resource_group" "taisclann" {
  name     = var.name
  location = var.location
  tags     = { application = "taisclann" }
}

resource "azurerm_kubernetes_cluster" "taisclann" {
  name                = var.name
  location            = azurerm_resource_group.taisclann.location
  resource_group_name = azurerm_resource_group.taisclann.name
  dns_prefix          = var.name

  default_node_pool {
    name                        = "system"
    vm_size                     = var.node_vm_size
    node_count                  = 1
    temporary_name_for_rotation = "rotate"
  }
  identity {
    type = "SystemAssigned"
  }
  network_profile {
    network_plugin = "azure"
    network_policy = "azure"
  }
  tags = { application = "taisclann" }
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
