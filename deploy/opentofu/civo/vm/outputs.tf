output "public_ip" {
  description = "Point the domain's DNS A record here."
  value       = civo_instance.taisclann.public_ip
}

output "next_steps" {
  value = <<-EOT
    1. Point ${var.domain} (DNS A record) at ${civo_instance.taisclann.public_ip}.
    2. Copy the database key somewhere safe (without it the data cannot be read):
         ssh ubuntu@${civo_instance.taisclann.public_ip} sudo cat /var/lib/taisclann/secrets/db_key
    3. Open https://${var.domain} and complete set-up with the token from:
         ssh ubuntu@${civo_instance.taisclann.public_ip} sudo cat /var/lib/taisclann/secrets/setup_token
    Progress: ssh ubuntu@${civo_instance.taisclann.public_ip} sudo tail -f /var/log/taisclann-bootstrap.log
  EOT
}
