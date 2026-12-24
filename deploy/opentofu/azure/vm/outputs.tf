output "public_ip" {
  description = "Point the domain's DNS A record here."
  value       = azurerm_public_ip.taisclann.ip_address
}

output "next_steps" {
  value = <<-EOT
    1. Point ${var.domain} (DNS A record) at ${azurerm_public_ip.taisclann.ip_address}.
    2. Copy the database key somewhere safe (without it the data cannot be read):
         ssh ubuntu@${azurerm_public_ip.taisclann.ip_address} sudo cat /var/lib/taisclann/secrets/db_key
    3. Open https://${var.domain} and complete set-up with the token from:
         ssh ubuntu@${azurerm_public_ip.taisclann.ip_address} sudo cat /var/lib/taisclann/secrets/setup_token
    Progress: ssh ubuntu@${azurerm_public_ip.taisclann.ip_address} sudo tail -f /var/log/taisclann-bootstrap.log
  EOT
}
