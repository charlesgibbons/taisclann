variable "name" {
  description = "Name for the machine and the resources around it."
  type        = string
  default     = "taisclann"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "Use lower-case letters, digits and hyphens."
  }
}

variable "domain" {
  description = "The host name people will use, such as taisclann.example.org. Point its DNS A record at the public_ip output; Caddy then gets a Let's Encrypt certificate."
  type        = string
  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}$", var.domain))
    error_message = "Give a host name such as taisclann.example.org."
  }
}

variable "acme_email" {
  description = "Email address for Let's Encrypt's expiry notices."
  type        = string
  validation {
    condition     = can(regex("^[^@'\\s]+@[^@'\\s]+$", var.acme_email))
    error_message = "Give an email address."
  }
}

variable "image" {
  description = "The Taisclann image. Pin a version."
  type        = string
  default     = "ghcr.io/charlesgibbons/taisclann:0.5.2"
}

variable "registry_username" {
  description = "GitHub user name, while the image is private."
  type        = string
  default     = ""
}

variable "registry_password" {
  description = "A GitHub token with read:packages, while the image is private. It goes into the machine's start-up data and the OpenTofu state: once the image is public, leave it empty."
  type        = string
  default     = ""
  sensitive   = true
  validation {
    condition     = !can(regex("'", var.registry_password))
    error_message = "The token cannot contain a quotation mark."
  }
}

variable "ssh_public_key" {
  description = "Your SSH public key, for administration (such as copying the database key off the machine)."
  type        = string
}

variable "ssh_allowed_cidrs" {
  description = "Addresses allowed to connect with SSH, such as [\"203.0.113.7/32\"]. Empty: SSH is closed."
  type        = list(string)
  default     = []
}

variable "data_disk_gb" {
  description = "Size of the data disk, which holds the database, its key and the nightly backups."
  type        = number
  default     = 20
}

variable "subscription_id" {
  description = "Azure subscription ID."
  type        = string
}

variable "location" {
  description = "Azure region."
  type        = string
  default     = "uksouth"
}

variable "vm_size" {
  description = "VM size."
  type        = string
  default     = "Standard_B2s"
}
