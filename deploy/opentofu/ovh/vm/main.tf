# Taisclann on one OVHcloud Public Cloud instance, with a high-speed block
# storage volume as the data disk. For off-machine backups, use volume
# snapshots or copy backups off (see deploy/README.md).

resource "openstack_compute_keypair_v2" "admin" {
  name       = var.name
  public_key = var.ssh_public_key
}

resource "openstack_networking_secgroup_v2" "taisclann" {
  name        = var.name
  description = "Taisclann: HTTPS, HTTP for certificates, SSH from listed addresses"
}

resource "openstack_networking_secgroup_rule_v2" "web" {
  for_each          = { http = ["tcp", 80], https = ["tcp", 443], http3 = ["udp", 443] }
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = each.value[0]
  port_range_min    = each.value[1]
  port_range_max    = each.value[1]
  remote_ip_prefix  = "0.0.0.0/0"
  security_group_id = openstack_networking_secgroup_v2.taisclann.id
}

resource "openstack_networking_secgroup_rule_v2" "ssh" {
  for_each          = toset(var.ssh_allowed_cidrs)
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = each.value
  security_group_id = openstack_networking_secgroup_v2.taisclann.id
}

resource "openstack_compute_instance_v2" "taisclann" {
  name            = var.name
  image_name      = "Ubuntu 24.04"
  flavor_name     = var.flavor
  key_pair        = openstack_compute_keypair_v2.admin.name
  security_groups = [openstack_networking_secgroup_v2.taisclann.name]
  user_data = templatefile("${path.module}/../../../vm/bootstrap.sh.tftpl", {
    domain            = var.domain
    acme_email        = var.acme_email
    image             = var.image
    registry_username = var.registry_username
    registry_password = var.registry_password
  })
  metadata = { application = "taisclann" }

  network {
    name = "Ext-Net" # OVHcloud's public network
  }

  lifecycle {
    ignore_changes = [user_data, image_name]
  }
}

resource "openstack_blockstorage_volume_v3" "data" {
  name        = "${var.name}-data"
  size        = var.data_disk_gb
  volume_type = "high-speed"

  lifecycle {
    prevent_destroy = true # the database lives here
  }
}

resource "openstack_compute_volume_attach_v2" "data" {
  instance_id = openstack_compute_instance_v2.taisclann.id
  volume_id   = openstack_blockstorage_volume_v3.data.id
}
