terraform {
  required_version = ">= 1.8"
  required_providers {
    civo = {
      source  = "civo/civo"
      version = "~> 1.1"
    }
  }
}

# The API key comes from the CIVO_TOKEN environment variable.
provider "civo" {
  region = var.region
}
