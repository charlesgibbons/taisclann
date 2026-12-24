# Pester tests for the Windows export scripts (Configuration Manager and
# Hyper-V/SCVMM), with every cmdlet that touches a real system mocked, so
# they run anywhere PowerShell 7 does: on Windows runners and in the pwsh
# container. The files they write go to $env:PESTER_EXPORTS (or a temporary
# folder), where the Go adapters read them in TestWindowsExportsFromPester.
#
#   Invoke-Pester -Path test/powershell -Output Detailed
#
# Plan rows: T60 (SCCM export script), T61 (Hyper-V and SCVMM export script).

BeforeAll {
    $script:Scripts = Join-Path $PSScriptRoot '..' '..' 'backend' 'internal' 'adapters' 'windows'
    $script:Out = if ($env:PESTER_EXPORTS) { $env:PESTER_EXPORTS } else { Join-Path ([IO.Path]::GetTempPath()) "taisclann-pester-$PID" }
    New-Item -ItemType Directory -Force -Path $script:Out | Out-Null

    # Off Windows, and on Windows without RSAT, these cmdlets don't exist.
    # Pester mocks only commands that exist, with the parameters they have,
    # so give each missing one a stand-in with the parameters the scripts use.
    $standIns = @{
        'Get-CimInstance'      = 'param($ComputerName, $ClassName, $Property, $CimSession, $Namespace, $Filter)'
        'New-CimSession'       = 'param($ComputerName)'
        'Remove-CimSession'    = 'param([Parameter(Position = 0)] $CimSession)'
        'Get-VM'               = 'param($ComputerName)'
        'Get-VMNetworkAdapter' = 'param($VM)'
        'Get-ClusterNode'      = 'param($Cluster)'
        'Get-SCVMMServer'      = 'param($ComputerName)'
        'Get-SCVMHostCluster'  = 'param($VMMServer)'
        'Get-SCVMHost'         = 'param($VMMServer)'
        'Get-SCVirtualMachine' = 'param($VMMServer)'
    }
    foreach ($name in $standIns.Keys) {
        if (-not (Get-Command $name -ErrorAction SilentlyContinue)) {
            Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("$($standIns[$name]) throw 'not mocked: $name'"))
        }
    }

    function script:Read-Export([string] $Path) {
        $raw = Get-Content -Raw -Path $Path
        $raw | ConvertFrom-Json -Depth 10
    }
}

Describe 'Export-SccmInventory.ps1' -Tag 'T60' {
    BeforeAll {
        Mock Import-Module {}
        Mock New-CimSession { [pscustomobject]@{ Name = 'cm01' } }
        Mock Remove-CimSession {} -RemoveParameterType CimSession
        # Mock bodies don't see the test's script variables, so the fake
        # Configuration Manager tables live in a global, removed afterwards.
        $global:TaisclannCmClasses = @{
            SMS_R_System = @(
                [pscustomobject]@{ ResourceId = 16777217; Name = 'FS-PRD-FILE01'; ResourceDomainORWorkgroup = 'EXAMPLE'; OperatingSystemNameandVersion = 'Microsoft Windows NT Server 10.0'; IPAddresses = @('10.2.0.5', 'fe80::1'); LastLogonUserName = 'svc-backup' }
                [pscustomobject]@{ ResourceId = 16777218; Name = 'SQL-PRD-DB01'; ResourceDomainORWorkgroup = 'EXAMPLE'; OperatingSystemNameandVersion = 'Microsoft Windows NT Server 10.0'; IPAddresses = @('10.2.0.6'); LastLogonUserName = $null }
            )
            SMS_G_System_OPERATING_SYSTEM = @(
                [pscustomobject]@{ ResourceID = 16777217; Caption = 'Microsoft Windows Server 2019 Standard'; Version = '10.0.17763' }
            )
            SMS_G_System_COMPUTER_SYSTEM = @([pscustomobject]@{ ResourceID = 16777217; Manufacturer = 'VMware, Inc.'; Model = 'VMware7,1' })
            SMS_G_System_PC_BIOS = @([pscustomobject]@{ ResourceID = 16777217; SerialNumber = 'VMW-42' })
            SMS_G_System_WORKSTATION_STATUS = @([pscustomobject]@{ ResourceID = 16777217; LastHardwareScan = [datetime]'2026-12-01T08:00:00' })
            SMS_G_System_QUICK_FIX_ENGINEERING = @(
                [pscustomobject]@{ ResourceID = 16777217; InstalledOn = '11/28/2026' }   # US order, as Windows writes it
                [pscustomobject]@{ ResourceID = 16777217; InstalledOn = '10/2/2026' }
                [pscustomobject]@{ ResourceID = 16777217; InstalledOn = 'not a date' }
                [pscustomobject]@{ ResourceID = 99999999; InstalledOn = '12/20/2026' }   # not a server
            )
            SMS_G_System_INSTALLED_SOFTWARE = @(
                foreach ($id in 1..6) { [pscustomobject]@{ ResourceID = 20000000 + $id; ProductName = 'Electronic Patient Record Client '; ProductVersion = $(if ($id -le 4) { '2026.3' } else { '2026.2' }); Publisher = 'Example Health' } }
                [pscustomobject]@{ ResourceID = 20000001; ProductName = 'Electronic Patient Record Client'; ProductVersion = '2026.3'; Publisher = 'Example Health' }  # twice on one device
                [pscustomobject]@{ ResourceID = 20000001; ProductName = 'Rare Tool'; ProductVersion = '1.0'; Publisher = 'Someone' }
                [pscustomobject]@{ ResourceID = 20000002; ProductName = ''; ProductVersion = '1'; Publisher = '' }
            )
        }
        Mock Get-CimInstance { $global:TaisclannCmClasses[$ClassName] } -RemoveParameterType CimSession
        $script:File = Join-Path $script:Out 'sccm.json'
        & (Join-Path $script:Scripts 'Export-SccmInventory.ps1') -SiteCode p01 -SiteServer cm01 -OutFile $script:File -MinDevices 3
        $script:Doc = Read-Export $script:File
    }

    It 'writes the taisclann-sccm/1 format with the site code in capitals' {
        $script:Doc.format | Should -Be 'taisclann-sccm/1'
        $script:Doc.siteCode | Should -Be 'P01'
        (Get-Content -Raw $script:File) | Should -Match '"generatedAt":"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"'
    }
    It 'asks only for server operating systems that are not obsolete' {
        Should -Invoke Get-CimInstance -Scope Describe -ParameterFilter { $ClassName -eq 'SMS_R_System' -and $Filter -like "*Server*" -and $Filter -like '*Obsolete = 0*' }
        Should -Invoke Get-CimInstance -Scope Describe -ParameterFilter { $Namespace -eq 'root\SMS\site_p01' }
    }
    It 'lists each server with its details' {
        $s = $script:Doc.servers | Where-Object name -EQ 'fs-prd-file01'
        $s.os | Should -Be 'Microsoft Windows Server 2019 Standard'
        $s.osVersion | Should -Be '10.0.17763'
        $s.ipAddresses | Should -Be @('10.2.0.5')
        $s.serialNumber | Should -Be 'VMW-42'
        $s.manufacturer | Should -Be 'VMware, Inc.'
        $s.lastSeen | Should -Be '2026-12-01'
    }
    It 'takes the newest patch date it can read' {
        ($script:Doc.servers | Where-Object name -EQ 'fs-prd-file01').lastPatched | Should -Be '2026-11-28'
    }
    It 'falls back to the system record when inventory is missing' {
        $s = $script:Doc.servers | Where-Object name -EQ 'sql-prd-db01'
        $s.os | Should -Be 'Microsoft Windows NT Server 10.0'
        $s.lastPatched | Should -BeNullOrEmpty
    }
    It 'counts each product once per device, with versions' {
        $p = $script:Doc.software | Where-Object name -EQ 'Electronic Patient Record Client'
        $p.devices | Should -Be 6
        $p.versions.'2026.3' | Should -Be 4
        $p.versions.'2026.2' | Should -Be 2
    }
    It 'leaves out products on fewer than -MinDevices devices, and blank names' {
        $script:Doc.software.name | Should -Not -Contain 'Rare Tool'
        $script:Doc.software.name | Should -Not -Contain ''
    }
    It 'closes the CIM session and leaves no temporary file' {
        Should -Invoke Remove-CimSession -Scope Describe -Times 1 -Exactly
        Test-Path "$($script:File).tmp" | Should -BeFalse
    }
    It 'refuses a site code that is not three letters or digits' {
        { & (Join-Path $script:Scripts 'Export-SccmInventory.ps1') -SiteCode 'P0;1' -SiteServer cm01 -OutFile (Join-Path $script:Out 'bad.json') } | Should -Throw
    }
    It 'still closes the CIM session when a query fails' {
        Mock Get-CimInstance { throw 'access denied' } -RemoveParameterType CimSession
        { & (Join-Path $script:Scripts 'Export-SccmInventory.ps1') -SiteCode P01 -SiteServer cm01 -OutFile (Join-Path $script:Out 'failed-sccm.tmpjson') } | Should -Throw '*access denied*'
        Should -Invoke Remove-CimSession -Scope It -Times 1 -Exactly
        Test-Path (Join-Path $script:Out 'failed-sccm.tmpjson') | Should -BeFalse
    }
}

Describe 'Export-HyperVInventory.ps1 from Hyper-V hosts' -Tag 'T61' {
    BeforeAll {
        Mock Import-Module {}
        Mock Get-ClusterNode { @([pscustomobject]@{ Name = 'HV01' }, [pscustomobject]@{ Name = 'HV02' }) } -ParameterFilter { $Cluster -eq 'HVCLUS01' }
        Mock Get-CimInstance {
            switch ($ClassName) {
                'Win32_OperatingSystem' { [pscustomobject]@{ Caption = 'Microsoft Windows Server 2022 Datacenter'; Version = '10.0.20348' } }
                'Win32_ComputerSystem' { [pscustomobject]@{ NumberOfLogicalProcessors = 64; TotalPhysicalMemory = 512GB } }
                'Win32_BIOS' { [pscustomobject]@{ SerialNumber = "CZ-$ComputerName" } }
            }
        }
        Mock Get-VM {
            if ($ComputerName -eq 'hv01') {
                [pscustomobject]@{ VMId = [guid]'7c1e0000-0000-0000-0000-000000000000'; Name = 'INT-PRD-APP01'; ProcessorCount = 4; MemoryAssigned = 16GB; MemoryStartup = 8GB; State = 'Running'; Generation = 2 }
                [pscustomobject]@{ VMId = [guid]'7c1e0000-0000-0000-0000-000000000001'; Name = 'INT-DEV-APP01'; ProcessorCount = 2; MemoryAssigned = 0; MemoryStartup = 4GB; State = 'Off'; Generation = 2 }
            }
        }
        Mock Get-VMNetworkAdapter { [pscustomobject]@{ IPAddresses = @('10.3.0.7', 'fe80::7') } } -ParameterFilter { $VM.Name -eq 'INT-PRD-APP01' } -RemoveParameterType VM
        Mock Get-VMNetworkAdapter { [pscustomobject]@{ IPAddresses = @() } } -ParameterFilter { $VM.Name -ne 'INT-PRD-APP01' } -RemoveParameterType VM
        $script:File = Join-Path $script:Out 'hyperv-hosts.json'
        & (Join-Path $script:Scripts 'Export-HyperVInventory.ps1') -Cluster HVCLUS01 -Host hv-dr-01 -OutFile $script:File
        $script:Doc = Read-Export $script:File
    }

    It 'writes the taisclann-hyperv/1 format from Hyper-V' {
        $script:Doc.format | Should -Be 'taisclann-hyperv/1'
        $script:Doc.source | Should -Be 'hyperv'
    }
    It 'lists the cluster with its node count, and standalone hosts without one' {
        $script:Doc.clusters[0].name | Should -Be 'hvclus01'
        $script:Doc.clusters[0].nodes | Should -Be 2
        ($script:Doc.hosts | Where-Object name -EQ 'hv-dr-01').cluster | Should -BeNullOrEmpty
        ($script:Doc.hosts | Where-Object name -EQ 'hv01').cluster | Should -Be 'hvclus01'
        $script:Doc.hosts.Count | Should -Be 3
    }
    It 'reads host hardware' {
        $h = $script:Doc.hosts | Where-Object name -EQ 'hv01'
        $h.cpu | Should -Be 64
        $h.memoryGb | Should -Be 512
        $h.serialNumber | Should -Be 'CZ-hv01'
        $h.os | Should -Be 'Microsoft Windows Server 2022 Datacenter'
    }
    It 'lists machines with IPv4 addresses only, and start-up memory when off' {
        $on = $script:Doc.vms | Where-Object name -EQ 'int-prd-app01'
        $on.ipAddresses | Should -Be @('10.3.0.7')
        $on.memoryGb | Should -Be 16
        $on.host | Should -Be 'hv01'
        $off = $script:Doc.vms | Where-Object name -EQ 'int-dev-app01'
        $off.memoryGb | Should -Be 4
        $off.state | Should -Be 'Off'
    }
    It 'needs at least one cluster or host' {
        { & (Join-Path $script:Scripts 'Export-HyperVInventory.ps1') -OutFile (Join-Path $script:Out 'none.json') } | Should -Throw '*at least one*'
    }
}

Describe 'Export-HyperVInventory.ps1 from SCVMM' -Tag 'T61' {
    BeforeAll {
        Mock Import-Module {}
        Mock Get-SCVMMServer { [pscustomobject]@{ Name = 'vmm01' } }
        $global:TaisclannVmmCluster = [pscustomobject]@{ Name = 'HVCLUS02'; Nodes = @('a', 'b', 'c') }
        $global:TaisclannVmmHost = [pscustomobject]@{ ComputerName = 'HV11.example.org'; HostCluster = $global:TaisclannVmmCluster; OperatingSystem = 'Windows Server 2022 Datacenter'; LogicalProcessorCount = 48; TotalMemory = 384GB }
        Mock Get-SCVMHostCluster { $global:TaisclannVmmCluster } -RemoveParameterType VMMServer
        Mock Get-SCVMHost { $global:TaisclannVmmHost } -RemoveParameterType VMMServer
        Mock Get-SCVirtualMachine {
            [pscustomobject]@{ VMId = [guid]'9a000000-0000-0000-0000-000000000000'; Name = 'PAS-PRD-APP02'; VMHost = $global:TaisclannVmmHost; CPUCount = 8; Memory = 32768; Status = 'Running'
                OperatingSystem = 'Windows Server 2019 Standard'; VirtualNetworkAdapters = @([pscustomobject]@{ IPv4Addresses = @('10.4.0.9') }) }
        } -RemoveParameterType VMMServer
        $script:File = Join-Path $script:Out 'hyperv-vmm.json'
        & (Join-Path $script:Scripts 'Export-HyperVInventory.ps1') -VmmServer vmm01 -OutFile $script:File
        $script:Doc = Read-Export $script:File
    }

    It 'reads SCVMM rather than the hosts' {
        $script:Doc.source | Should -Be 'scvmm'
        Should -Invoke Get-SCVMMServer -Scope Describe -ParameterFilter { $ComputerName -eq 'vmm01' }
    }
    It 'maps clusters, hosts and machines' {
        $script:Doc.clusters[0].nodes | Should -Be 3
        $script:Doc.hosts[0].name | Should -Be 'hv11.example.org'
        $script:Doc.hosts[0].cluster | Should -Be 'hvclus02'
        $v = $script:Doc.vms[0]
        $v.name | Should -Be 'pas-prd-app02'
        $v.memoryGb | Should -Be 32
        $v.ipAddresses | Should -Be @('10.4.0.9')
        $v.cluster | Should -Be 'hvclus02'
    }
}

AfterAll {
    Remove-Variable -Scope Global -Name TaisclannCmClasses, TaisclannVmmCluster, TaisclannVmmHost -ErrorAction SilentlyContinue
}
