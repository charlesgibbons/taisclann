# Taisclann on one Azure VM, with a premium SSD managed data disk. For
# off-machine backups, add the disk to an Azure Backup vault (see
# deploy/README.md): the nightly copies stay on the data disk itself.

resource "azurerm_resource_group" "taisclann" {
  name     = var.name
  location = var.location
  tags     = { application = "taisclann" }
}

resource "azurerm_virtual_network" "taisclann" {
  name                = var.name
  location            = azurerm_resource_group.taisclann.location
  resource_group_name = azurerm_resource_group.taisclann.name
  address_space       = ["10.42.0.0/24"]
}

resource "azurerm_subnet" "taisclann" {
  name                 = var.name
  resource_group_name  = azurerm_resource_group.taisclann.name
  virtual_network_name = azurerm_virtual_network.taisclann.name
  address_prefixes     = ["10.42.0.0/26"]
}

resource "azurerm_network_security_group" "taisclann" {
  name                = var.name
  location            = azurerm_resource_group.taisclann.location
  resource_group_name = azurerm_resource_group.taisclann.name

  security_rule {
    name                       = "web"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "443"]
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
  dynamic "security_rule" {
    for_each = length(var.ssh_allowed_cidrs) > 0 ? [1] : []
    content {
      name                       = "ssh"
      priority                   = 110
      direction                  = "Inbound"
      access                     = "Allow"
      protocol                   = "Tcp"
      source_port_range          = "*"
      destination_port_range     = "22"
      source_address_prefixes    = var.ssh_allowed_cidrs
      destination_address_prefix = "*"
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "taisclann" {
  subnet_id                 = azurerm_subnet.taisclann.id
  network_security_group_id = azurerm_network_security_group.taisclann.id
}

resource "azurerm_public_ip" "taisclann" {
  name                = var.name
  location            = azurerm_resource_group.taisclann.location
  resource_group_name = azurerm_resource_group.taisclann.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "taisclann" {
  name                = var.name
  location            = azurerm_resource_group.taisclann.location
  resource_group_name = azurerm_resource_group.taisclann.name
  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.taisclann.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.taisclann.id
  }
}

resource "azurerm_linux_virtual_machine" "taisclann" {
  name                  = var.name
  location              = azurerm_resource_group.taisclann.location
  resource_group_name   = azurerm_resource_group.taisclann.name
  size                  = var.vm_size
  admin_username        = "ubuntu"
  network_interface_ids = [azurerm_network_interface.taisclann.id]
  custom_data = base64encode(templatefile("${path.module}/../../../vm/bootstrap.sh.tftpl", {
    domain            = var.domain, acme_email = var.acme_email, image = var.image,
    registry_username = var.registry_username, registry_password = var.registry_password
  }))

  admin_ssh_key {
    username   = "ubuntu"
    public_key = var.ssh_public_key
  }
  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Premium_LRS"
  }
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }
  secure_boot_enabled = true
  vtpm_enabled        = true
  tags                = { application = "taisclann" }

  lifecycle {
    ignore_changes = [source_image_reference, custom_data]
  }
}

resource "azurerm_managed_disk" "data" {
  name                 = "${var.name}-data"
  location             = azurerm_resource_group.taisclann.location
  resource_group_name  = azurerm_resource_group.taisclann.name
  storage_account_type = "Premium_LRS"
  create_option        = "Empty"
  disk_size_gb         = var.data_disk_gb
  tags                 = { application = "taisclann" }

  lifecycle {
    prevent_destroy = true # the database lives here
  }
}

resource "azurerm_virtual_machine_data_disk_attachment" "data" {
  managed_disk_id    = azurerm_managed_disk.data.id
  virtual_machine_id = azurerm_linux_virtual_machine.taisclann.id
  lun                = 0
  caching            = "None" # a database disk: writes go straight to it
}
