output "public_ip" {
  description = "Point the domain's DNS A record here."
  value       = openstack_compute_instance_v2.taisclann.access_ip_v4
}

output "next_steps" {
  value = <<-EOT
    1. Point ${var.domain} (DNS A record) at ${openstack_compute_instance_v2.taisclann.access_ip_v4}.
    2. Copy the database key somewhere safe (without it the data cannot be read):
         ssh ubuntu@${openstack_compute_instance_v2.taisclann.access_ip_v4} sudo cat /var/lib/taisclann/secrets/db_key
    3. Open https://${var.domain} and complete set-up with the token from:
         ssh ubuntu@${openstack_compute_instance_v2.taisclann.access_ip_v4} sudo cat /var/lib/taisclann/secrets/setup_token
    Progress: ssh ubuntu@${openstack_compute_instance_v2.taisclann.access_ip_v4} sudo tail -f /var/log/taisclann-bootstrap.log
  EOT
}
