terraform {
  required_version = ">= 1.8"
  required_providers {
    openstack = {
      source  = "terraform-provider-openstack/openstack"
      version = "~> 3.0"
    }
  }
}

# OVHcloud Public Cloud is OpenStack: the credentials come from the OS_*
# environment variables in the project's OpenStack RC file (Public Cloud →
# Users & Roles → Download OpenStack's RC file).
provider "openstack" {
  region = var.region
}
