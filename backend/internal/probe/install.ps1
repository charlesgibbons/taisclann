# Installs the Taisclann probe on Windows from Taisclann itself. Run it as an
# administrator (or as SYSTEM from Intune, Configuration Manager or a Group
# Policy startup script). It is safe to run again: an enrolled host is left
# alone unless -Force is given.
param(
    [string]$Code = $env:TAISCLANN_PROBE_CODE,
    [string]$Url = '__TAISCLANN_URL__',
    [string]$CertSha256 = '__TAISCLANN_CERT_SHA256__',
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (-not $Code -or $Code -like '__*') { throw 'Give the enrolment code: -Code tcpe_... or $env:TAISCLANN_PROBE_CODE' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this as an administrator, so the probe can see every service and the update state.'
}
$identity = Join-Path $env:ProgramData 'Taisclann\Probe\identity.json'
if ((Test-Path $identity) -and -not $Force) { Write-Output "The Taisclann probe is already enrolled on $env:COMPUTERNAME."; return }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($CertSha256 -and $CertSha256 -notlike '__*') {
    # Taisclann's certificate is self-signed: trust exactly that certificate.
    if (-not ('TaisclannPin' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class TaisclannPin {
    public static string Want;
    public static readonly RemoteCertificateValidationCallback Callback = Check;
    static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
        if (cert == null) return false;
        using (var h = SHA256.Create()) {
            return BitConverter.ToString(h.ComputeHash(cert.GetRawCertData())).Replace("-", "").ToLowerInvariant() == Want;
        }
    }
}
'@
    }
    [TaisclannPin]::Want = $CertSha256.ToLowerInvariant()
    [Net.ServicePointManager]::ServerCertificateValidationCallback = [TaisclannPin]::Callback
}
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$dir = Join-Path $env:ProgramData ('Taisclann\install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
try {
    $exe = Join-Path $dir 'taisclann-probe.exe'
    (New-Object Net.WebClient).DownloadFile("$Url/api/probe/download/windows/$arch", $exe)
    $codeFile = Join-Path $dir 'code'
    [IO.File]::WriteAllText($codeFile, $Code)
    & $exe install --url $Url --code-file $codeFile
    if ($LASTEXITCODE -ne 0) { throw "the probe's installer failed with exit code $LASTEXITCODE" }
} finally {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
