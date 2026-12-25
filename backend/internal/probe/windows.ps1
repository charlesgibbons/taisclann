# Read by the Taisclann probe on Windows. It only reads: nothing here changes
# the host. The result is one JSON object on standard output.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = [ordered]@{ warnings = @() }
$skip = "$env:TAISCLANN_PROBE_SKIP" -split ','


$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$enc = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$r.machineGuid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
$r.caption = [string]$os.Caption
$r.version = [string]$os.Version
$r.displayVersion = [string]$cv.DisplayVersion
$r.ubr = [string]$cv.UBR
if ($os.LastBootUpTime) { $r.lastBoot = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-dd') }
$r.memory = [double]$cs.TotalPhysicalMemory
$r.manufacturer = [string]$cs.Manufacturer
$r.model = [string]$cs.Model
$r.serial = [string]$bios.SerialNumber
$r.assetTag = [string]$enc.SMBIOSAssetTag
$r.domain = [string]$cs.Domain
$r.partOfDomain = [bool]$cs.PartOfDomain

$r.services = @(Get-Service | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { [string]$_.Name })

$names = @{}
Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
$r.sockets = @(Get-NetTCPConnection -State Listen, Established | ForEach-Object {
    [ordered]@{ s = [string]$_.State; la = [string]$_.LocalAddress; lp = [int]$_.LocalPort
                ra = [string]$_.RemoteAddress; rp = [int]$_.RemotePort; n = [string]$names[[int]$_.OwningProcess] }
})
if ($r.sockets.Count -eq 0) { $r.warnings += 'Get-NetTCPConnection returned nothing' }

$keys = @()
if ($skip -notcontains 'software') { $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$r.software = @(Get-ItemProperty $keys | Where-Object {
    $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName -and -not $_.ReleaseType
} | ForEach-Object { [ordered]@{ n = [string]$_.DisplayName; v = [string]$_.DisplayVersion; p = [string]$_.Publisher } }) }

$last = $null
$hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($hf) { $last = [datetime]$hf.InstalledOn }
$session = $null
if ($skip -notcontains 'patch') { $session = New-Object -ComObject Microsoft.Update.Session }
if ($skip -contains 'patch') { } elseif ($session) {
    $hs = $session.CreateUpdateSearcher()
    $n = $hs.GetTotalHistoryCount()
    if ($n -gt 0) {
        $h = $hs.QueryHistory(0, [Math]::Min($n, 100)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 } |
            Sort-Object Date -Descending | Select-Object -First 1
        if ($h -and (-not $last -or $h.Date -gt $last)) { $last = $h.Date }
    }
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $false
    $res = $null
    try { $res = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0") } catch {
        try { $searcher.Online = $true; $res = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0") } catch {
            $r.warnings += ('Windows Update search failed: ' + $_.Exception.Message)
        }
    }
    if ($res) {
        $pending = 0; $security = 0; $cves = @()
        foreach ($u in $res.Updates) {
            $pending++
            $cats = @($u.Categories | ForEach-Object { $_.Name })
            if ($u.MsrcSeverity -or ($cats -contains 'Security Updates') -or ($cats -contains 'Critical Updates')) { $security++ }
            foreach ($c in $u.CveIDs) { $cves += [string]$c }
        }
        $r.pending = $pending; $r.pendingSecurity = $security; $r.cves = @($cves | Sort-Object -Unique)
    }
} else { $r.warnings += 'the Windows Update agent is not available' }
if ($last) { $r.lastPatched = $last.ToUniversalTime().ToString('yyyy-MM-dd') }
$r.rebootRequired = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$r | ConvertTo-Json -Depth 4 -Compress
