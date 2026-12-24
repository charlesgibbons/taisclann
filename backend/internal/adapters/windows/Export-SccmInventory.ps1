<#
.SYNOPSIS
  Exports servers and installed software from Microsoft Configuration Manager
  (SCCM) for Taisclann's "Configuration Manager" connection.

.DESCRIPTION
  Reads the SMS Provider over WMI/CIM, read-only, and writes one JSON file in
  the format taisclann-sccm/1. Run it on a schedule (Task Scheduler, daily)
  as an account with Read-only Analyst rights in Configuration Manager, and
  write the file where a Taisclann collector reads it: a share mounted into
  the collector's /data/inputs folder, for example.

  Software is aggregated here, so the file stays small: one line per product
  with how many devices have it and which versions. Each server gets the date
  of its latest installed update, from Win32_QuickFixEngineering inventory.

.EXAMPLE
  .\Export-SccmInventory.ps1 -SiteCode P01 -SiteServer cm01.example.org -OutFile \\files\taisclann\sccm\inventory.json
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9]{3}$')] [string] $SiteCode,
  [string] $SiteServer = $env:COMPUTERNAME,
  [Parameter(Mandatory)] [string] $OutFile,
  [int] $MinDevices = 3
)
$ErrorActionPreference = 'Stop'
$ns = "root\SMS\site_$SiteCode"
$cim = New-CimSession -ComputerName $SiteServer

function Get-Class([string] $Class, [string[]] $Property, [string] $Filter) {
  $query = @{ CimSession = $cim; Namespace = $ns; ClassName = $Class; Property = $Property }
  if ($Filter) { $query.Filter = $Filter }
  Get-CimInstance @query
}

function ConvertTo-IsoDate($Value) {
  if ($null -eq $Value -or "$Value" -eq '') { return $null }
  if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd') }
  $d = [datetime]::MinValue
  # Win32_QuickFixEngineering.InstalledOn is free text: try the usual forms.
  foreach ($f in 'M/d/yyyy', 'MM/dd/yyyy', 'd/M/yyyy', 'yyyy-MM-dd', 'yyyyMMdd') {
    if ([datetime]::TryParseExact("$Value", $f, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref] $d)) { return $d.ToString('yyyy-MM-dd') }
  }
  return $null
}

try {
  # Servers: systems with a server operating system.
  $systems = Get-Class SMS_R_System @('ResourceId', 'Name', 'ResourceDomainORWorkgroup', 'OperatingSystemNameandVersion', 'IPAddresses', 'LastLogonUserName') `
    "OperatingSystemNameandVersion LIKE '%Server%' AND Obsolete = 0"
  $ids = @{}
  foreach ($s in $systems) { $ids[[int]$s.ResourceId] = $true }

  $os = @{}; foreach ($o in Get-Class SMS_G_System_OPERATING_SYSTEM @('ResourceID', 'Caption', 'Version')) { $os[[int]$o.ResourceID] = $o }
  $cs = @{}; foreach ($c in Get-Class SMS_G_System_COMPUTER_SYSTEM @('ResourceID', 'Manufacturer', 'Model')) { $cs[[int]$c.ResourceID] = $c }
  $bios = @{}; foreach ($b in Get-Class SMS_G_System_PC_BIOS @('ResourceID', 'SerialNumber')) { $bios[[int]$b.ResourceID] = $b.SerialNumber }
  $scan = @{}; foreach ($w in Get-Class SMS_G_System_WORKSTATION_STATUS @('ResourceID', 'LastHardwareScan')) { $scan[[int]$w.ResourceID] = $w.LastHardwareScan }
  $patched = @{}
  foreach ($q in Get-Class SMS_G_System_QUICK_FIX_ENGINEERING @('ResourceID', 'InstalledOn')) {
    $id = [int]$q.ResourceID
    if (-not $ids.ContainsKey($id)) { continue }
    $d = ConvertTo-IsoDate $q.InstalledOn
    if ($d -and (-not $patched.ContainsKey($id) -or $d -gt $patched[$id])) { $patched[$id] = $d }
  }

  $servers = foreach ($s in $systems) {
    $id = [int]$s.ResourceId
    [ordered]@{
      name           = "$($s.Name)".ToLowerInvariant()
      domain         = $s.ResourceDomainORWorkgroup
      os             = if ($os[$id]) { $os[$id].Caption } else { $s.OperatingSystemNameandVersion }
      osVersion      = if ($os[$id]) { $os[$id].Version } else { $null }
      ipAddresses    = @($s.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
      lastPatched    = $patched[$id]
      lastSeen       = ConvertTo-IsoDate $scan[$id]
      manufacturer   = if ($cs[$id]) { $cs[$id].Manufacturer } else { $null }
      model          = if ($cs[$id]) { $cs[$id].Model } else { $null }
      serialNumber   = $bios[$id]
      lastLogonUser  = $s.LastLogonUserName
    }
  }

  # Software on all clients, one line per product.
  $products = @{}
  foreach ($p in Get-Class SMS_G_System_INSTALLED_SOFTWARE @('ResourceID', 'ProductName', 'ProductVersion', 'Publisher')) {
    $name = "$($p.ProductName)".Trim()
    if ($name -eq '') { continue }
    $key = $name.ToLowerInvariant()
    if (-not $products.ContainsKey($key)) {
      $products[$key] = @{ name = $name; publisher = "$($p.Publisher)".Trim(); devices = @{}; versions = @{} }
    }
    $e = $products[$key]
    $rid = [int]$p.ResourceID
    if (-not $e.devices.ContainsKey($rid)) {
      $e.devices[$rid] = $true
      $v = "$($p.ProductVersion)".Trim()
      $e.versions[$v] = 1 + [int]$e.versions[$v]
    }
  }
  $software = foreach ($e in $products.Values) {
    if ($e.devices.Count -lt $MinDevices) { continue }
    [ordered]@{ name = $e.name; publisher = $e.publisher; devices = $e.devices.Count; versions = $e.versions }
  }

  $doc = [ordered]@{
    format      = 'taisclann-sccm/1'
    generatedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    siteCode    = $SiteCode.ToUpperInvariant()
    servers     = @($servers)
    software    = @($software)
  }
  # Write to a temporary file, then replace, so a collector never reads half a file.
  $tmp = "$OutFile.tmp"
  $doc | ConvertTo-Json -Depth 6 -Compress | Set-Content -Path $tmp -Encoding UTF8
  Move-Item -Path $tmp -Destination $OutFile -Force
  Write-Host "Wrote $(@($servers).Count) servers and $(@($software).Count) products to $OutFile"
}
finally {
  Remove-CimSession $cim
}
