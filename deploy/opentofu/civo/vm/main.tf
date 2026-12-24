# Taisclann on one Civo instance, with a Civo volume as the data disk. Civo
# has no scheduled volume snapshots: the nightly copies stay on the volume,
# so also copy backups off it (see deploy/README.md).

data "civo_disk_image" "ubuntu" {
  filter {
    key    = "name"
    values = ["ubuntu-noble"]
  }
}

resource "civo_network" "taisclann" {
  label = var.name
}

resource "civo_firewall" "taisclann" {
  name                 = var.name
  network_id           = civo_network.taisclann.id
  create_default_rules = false

  ingress_rule {
    label      = "https"
    protocol   = "tcp"
    port_range = "443"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
  ingress_rule {
    label      = "http3"
    protocol   = "udp"
    port_range = "443"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
  ingress_rule {
    label      = "http"
    protocol   = "tcp"
    port_range = "80"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
  dynamic "ingress_rule" {
    for_each = length(var.ssh_allowed_cidrs) > 0 ? [1] : []
    content {
      label      = "ssh"
      protocol   = "tcp"
      port_range = "22"
      cidr       = var.ssh_allowed_cidrs
      action     = "allow"
    }
  }
  egress_rule {
    label      = "all"
    protocol   = "tcp"
    port_range = "1-65535"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
  egress_rule {
    label      = "all-udp"
    protocol   = "udp"
    port_range = "1-65535"
    cidr       = ["0.0.0.0/0"]
    action     = "allow"
  }
}

resource "civo_ssh_key" "admin" {
  name       = var.name
  public_key = var.ssh_public_key
}

resource "civo_instance" "taisclann" {
  hostname     = var.name
  size         = var.size
  disk_image   = data.civo_disk_image.ubuntu.diskimages[0].id
  network_id   = civo_network.taisclann.id
  firewall_id  = civo_firewall.taisclann.id
  sshkey_id    = civo_ssh_key.admin.id
  initial_user = "ubuntu"
  script = templatefile("${path.module}/../../../vm/bootstrap.sh.tftpl", {
    domain            = var.domain, acme_email = var.acme_email, image = var.image,
    registry_username = var.registry_username, registry_password = var.registry_password
  })
  tags = ["taisclann"]

  lifecycle {
    ignore_changes = [script, disk_image]
  }
}

resource "civo_volume" "data" {
  name       = "${var.name}-data"
  size_gb    = var.data_disk_gb
  network_id = civo_network.taisclann.id

  lifecycle {
    prevent_destroy = true # the database lives here
  }
}

resource "civo_volume_attachment" "data" {
  instance_id = civo_instance.taisclann.id
  volume_id   = civo_volume.data.id
}
