# Taisclann on one Compute Engine VM, with a balanced persistent data disk
# snapshotted nightly by a snapshot schedule.

resource "google_project_service" "compute" {
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

resource "google_compute_address" "taisclann" {
  name       = var.name
  depends_on = [google_project_service.compute]
}

resource "google_compute_resource_policy" "nightly" {
  name = "${var.name}-nightly"
  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "02:00"
      }
    }
    retention_policy {
      max_retention_days    = 14
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }
    snapshot_properties {
      labels = { application = "taisclann" }
    }
  }
  depends_on = [google_project_service.compute]
}

resource "google_compute_disk" "data" {
  name   = "${var.name}-data"
  type   = "pd-balanced"
  size   = var.data_disk_gb
  labels = { application = "taisclann" }

  lifecycle {
    prevent_destroy = true # the database lives here
  }
  depends_on = [google_project_service.compute]
}

resource "google_compute_disk_resource_policy_attachment" "nightly" {
  name = google_compute_resource_policy.nightly.name
  disk = google_compute_disk.data.name
}

resource "google_compute_instance" "taisclann" {
  name         = var.name
  machine_type = var.machine_type
  tags         = [var.name]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 20
      type  = "pd-balanced"
    }
  }
  attached_disk {
    source      = google_compute_disk.data.id
    device_name = "taisclann-data"
  }
  network_interface {
    network = "default"
    access_config {
      nat_ip = google_compute_address.taisclann.address
    }
  }
  metadata = {
    user-data = templatefile("${path.module}/../../../vm/bootstrap.sh.tftpl", {
      domain            = var.domain, acme_email = var.acme_email, image = var.image,
      registry_username = var.registry_username, registry_password = var.registry_password
    })
    ssh-keys               = "ubuntu:${var.ssh_public_key}"
    block-project-ssh-keys = "true"
  }
  shielded_instance_config {
    enable_secure_boot = true
  }
  labels = { application = "taisclann" }

  lifecycle {
    ignore_changes = [boot_disk[0].initialize_params[0].image]
  }
}

resource "google_compute_firewall" "web" {
  name          = "${var.name}-web"
  network       = "default"
  target_tags   = [var.name]
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
  allow {
    protocol = "udp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "ssh" {
  count         = length(var.ssh_allowed_cidrs) > 0 ? 1 : 0
  name          = "${var.name}-ssh"
  network       = "default"
  target_tags   = [var.name]
  source_ranges = var.ssh_allowed_cidrs
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
