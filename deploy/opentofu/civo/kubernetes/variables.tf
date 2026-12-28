variable "name" {
  description = "Name for the cluster and the resources around it."
  type        = string
  default     = "taisclann"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "Use lower-case letters, digits and hyphens."
  }
}

variable "domain" {
  description = "The host name people will use, such as taisclann.example.org. Point it at the load balancer once it exists; cert-manager then gets a Let's Encrypt certificate."
  type        = string
  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,}$", var.domain))
    error_message = "Give a host name such as taisclann.example.org."
  }
}

variable "acme_email" {
  description = "Email address for Let's Encrypt's expiry notices."
  type        = string
}

variable "image" {
  description = "The Taisclann image. Pin a version."
  type        = string
  default     = "ghcr.io/charlesgibbons/taisclann:0.4.2"
}

variable "registry_username" {
  description = "GitHub user name, while the image is private."
  type        = string
  default     = ""
}

variable "registry_password" {
  description = "A GitHub token with read:packages, while the image is private. It is kept in a Kubernetes secret and the OpenTofu state: once the image is public, leave it empty."
  type        = string
  default     = ""
  sensitive   = true
}

variable "lets_encrypt_staging" {
  description = "Use Let's Encrypt's staging server while trying things out."
  type        = bool
  default     = false
}

variable "region" {
  description = "Civo region."
  type        = string
  default     = "LON1"
}

variable "node_size" {
  description = "Node size."
  type        = string
  default     = "g4s.kube.medium"
}

variable "api_allowed_cidrs" {
  description = "Addresses allowed to reach the Kubernetes API (it needs authentication either way)."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}
