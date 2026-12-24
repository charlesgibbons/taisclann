<#
.SYNOPSIS
  Exports Hyper-V clusters, hosts and virtual machines for Taisclann's
  "Hyper-V" connection, from SCVMM or directly from Hyper-V hosts.

.DESCRIPTION
  Read-only. Writes one JSON file in the format taisclann-hyperv/1. Run it on
  a schedule (Task Scheduler, daily) and write the file where a Taisclann
  collector reads it: a share mounted into the collector's /data/inputs
  folder, for example.

  With -VmmServer it reads System Center Virtual Machine Manager (needs the
  VirtualMachineManager module and a read-only VMM role). Otherwise it reads
  the failover clusters and standalone hosts you name (needs the Hyper-V and
  FailoverClusters modules, and an account in each host's Hyper-V
  Administrators group, as Hyper-V has no read-only role).

.EXAMPLE
  .\Export-HyperVInventory.ps1 -VmmServer vmm01.example.org -OutFile \\files\taisclann\hyperv\inventory.json
.EXAMPLE
  .\Export-HyperVInventory.ps1 -Cluster hvclus01,hvclus02 -Host hv-dr-01 -OutFile \\files\taisclann\hyperv\inventory.json
#>
[CmdletBinding(DefaultParameterSetName = 'Hosts')]
param(
  [Parameter(ParameterSetName = 'Vmm', Mandatory)] [string] $VmmServer,
  [Parameter(ParameterSetName = 'Hosts')] [string[]] $Cluster = @(),
  [Parameter(ParameterSetName = 'Hosts')] [Alias('Host')] [string[]] $HostName = @(),
  [Parameter(Mandatory)] [string] $OutFile
)
$ErrorActionPreference = 'Stop'
$clusters = @(); $hosts = @(); $vms = @()

function GB([double] $bytes) { [math]::Round($bytes / 1GB, 1) }

if ($PSCmdlet.ParameterSetName -eq 'Vmm') {
  Import-Module VirtualMachineManager
  $vmm = Get-SCVMMServer -ComputerName $VmmServer
  foreach ($c in Get-SCVMHostCluster -VMMServer $vmm) {
    $clusters += [ordered]@{ name = $c.Name.ToLowerInvariant(); nodes = @($c.Nodes).Count }
  }
  foreach ($h in Get-SCVMHost -VMMServer $vmm) {
    $hosts += [ordered]@{
      name = $h.ComputerName.ToLowerInvariant(); cluster = if ($h.HostCluster) { $h.HostCluster.Name.ToLowerInvariant() } else { $null }
      os = "$($h.OperatingSystem)"; cpu = $h.LogicalProcessorCount; memoryGb = GB $h.TotalMemory
    }
  }
  foreach ($v in Get-SCVirtualMachine -VMMServer $vmm) {
    $ips = @($v.VirtualNetworkAdapters | ForEach-Object { $_.IPv4Addresses } | Where-Object { $_ })
    $vms += [ordered]@{
      id = "$($v.VMId)"; name = $v.Name.ToLowerInvariant(); host = "$($v.VMHost.ComputerName)".ToLowerInvariant()
      cluster = if ($v.VMHost.HostCluster) { $v.VMHost.HostCluster.Name.ToLowerInvariant() } else { $null }
      cpu = $v.CPUCount; memoryGb = [math]::Round($v.Memory / 1024, 1); state = "$($v.Status)"
      os = "$($v.OperatingSystem)"; ipAddresses = $ips
    }
  }
  $source = 'scvmm'
}
else {
  if ($Cluster.Count + $HostName.Count -eq 0) { throw 'Name at least one -Cluster or -Host, or use -VmmServer.' }
  Import-Module Hyper-V
  $hostCluster = @{}
  if ($Cluster.Count -gt 0) {
    Import-Module FailoverClusters
    foreach ($c in $Cluster) {
      $nodes = @(Get-ClusterNode -Cluster $c | ForEach-Object { $_.Name.ToLowerInvariant() })
      $clusters += [ordered]@{ name = $c.ToLowerInvariant(); nodes = $nodes.Count }
      foreach ($n in $nodes) { $hostCluster[$n] = $c.ToLowerInvariant() }
    }
  }
  $all = @($hostCluster.Keys) + @($HostName | ForEach-Object { $_.ToLowerInvariant() }) | Sort-Object -Unique
  foreach ($h in $all) {
    $os = Get-CimInstance -ComputerName $h -ClassName Win32_OperatingSystem -Property Caption, Version
    $cs = Get-CimInstance -ComputerName $h -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors, TotalPhysicalMemory
    $bios = Get-CimInstance -ComputerName $h -ClassName Win32_BIOS -Property SerialNumber
    $hosts += [ordered]@{
      name = $h; cluster = $hostCluster[$h]; os = $os.Caption; osVersion = $os.Version
      cpu = $cs.NumberOfLogicalProcessors; memoryGb = GB $cs.TotalPhysicalMemory; serialNumber = $bios.SerialNumber
    }
    foreach ($v in Get-VM -ComputerName $h) {
      $ips = @(Get-VMNetworkAdapter -VM $v | ForEach-Object { $_.IPAddresses } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
      $mem = if ($v.MemoryAssigned -gt 0) { $v.MemoryAssigned } else { $v.MemoryStartup }
      $vms += [ordered]@{
        id = "$($v.VMId)"; name = $v.Name.ToLowerInvariant(); host = $h; cluster = $hostCluster[$h]
        cpu = $v.ProcessorCount; memoryGb = GB $mem; state = "$($v.State)"; generation = $v.Generation; ipAddresses = $ips
      }
    }
  }
  $source = 'hyperv'
}

$doc = [ordered]@{
  format      = 'taisclann-hyperv/1'
  generatedAt = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  source      = $source
  clusters    = @($clusters)
  hosts       = @($hosts)
  vms         = @($vms)
}
# Write to a temporary file, then replace, so a collector never reads half a file.
$tmp = "$OutFile.tmp"
$doc | ConvertTo-Json -Depth 6 -Compress | Set-Content -Path $tmp -Encoding UTF8
Move-Item -Path $tmp -Destination $OutFile -Force
Write-Host "Wrote $($clusters.Count) clusters, $($hosts.Count) hosts and $($vms.Count) machines to $OutFile"
