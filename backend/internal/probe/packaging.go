package probe

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"
)

//go:embed install.ps1
var windowsInstaller string

// CodePlaceholder stands for the enrolment code in a package until the
// browser fills it in: Taisclann never keeps the code itself.
const CodePlaceholder = "__TAISCLANN_PROBE_CODE__"

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// WindowsInstaller is install.ps1 for one Taisclann: its address and, for a
// self-signed certificate, the certificate's SHA-256. code may be empty.
func WindowsInstaller(url, certSHA256, code string) string {
	s := strings.Replace(windowsInstaller, "'__TAISCLANN_URL__'", psQuote(url), 1)
	s = strings.Replace(s, "'__TAISCLANN_CERT_SHA256__'", psQuote(certSHA256), 1)
	if code != "" {
		s = strings.Replace(s, "[string]$Code = $env:TAISCLANN_PROBE_CODE", "[string]$Code = "+psQuote(code), 1)
	}
	return s
}

// RemotingScript installs the probe on many Windows servers over PowerShell
// remoting (WinRM), run by an administrator with their own credentials:
// Taisclann never handles them.
func RemotingScript(url, certSHA256, code string) string {
	body := WindowsInstaller(url, certSHA256, "")
	return `# Installs the Taisclann probe on Windows servers over PowerShell remoting (WinRM).
# Run it from a Windows machine as an administrator of those servers:
#   .\Deploy-TaisclannProbe.ps1 -ComputerName srv1, srv2, srv3
#   Get-Content servers.txt | .\Deploy-TaisclannProbe.ps1
# It uses your own Windows sign-in (or -Credential); Taisclann never sees it.
[CmdletBinding()]
param(
    [Parameter(Mandatory, ValueFromPipeline)][string[]]$ComputerName,
    [pscredential]$Credential,
    [int]$ThrottleLimit = 16,
    [switch]$Force
)
begin {
    $code = ` + psQuote(code) + `
    $installer = [scriptblock]::Create(@'
` + body + `
'@)
    $all = @()
}
process { $all += $ComputerName }
end {
    $p = @{ ComputerName = $all; ScriptBlock = $installer; ThrottleLimit = $ThrottleLimit; ErrorAction = 'Continue'
            ArgumentList = @($code, ` + psQuote(url) + `, ` + psQuote(certSHA256) + `, [bool]$Force) }
    if ($Credential) { $p.Credential = $Credential }
    Invoke-Command @p | ForEach-Object { "{0}: {1}" -f $_.PSComputerName, $_ }
}
`
}

// AnsiblePlaybook installs the probe on Linux, macOS and Windows hosts. Each
// build is checked against its SHA-256 before it runs.
func AnsiblePlaybook(url string, sha256s map[string]string) string {
	var keys []string
	for k := range sha256s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var shas strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&shas, "      %s: %s\n", strings.ReplaceAll(k, "/", "_"), sha256s[k])
	}
	return `# Installs the Taisclann probe on Linux, macOS and Windows hosts.
#
# Keep the enrolment code out of the playbook, in Ansible Vault:
#   ansible-vault encrypt_string 'tcpe_...' --name taisclann_probe_code > group_vars/all/taisclann.yml
# Then:
#   ansible-playbook -i inventory taisclann-probe.yml
#
# Running it again leaves enrolled hosts alone.
- name: Install the Taisclann probe
  hosts: "{{ taisclann_hosts | default('all') }}"
  gather_facts: true
  vars:
    taisclann_url: "` + url + `"
    # Each build's SHA-256, from this Taisclann, so a changed download is refused.
    taisclann_probe_sha256:
` + shas.String() + `    probe_arch: "{{ 'arm64' if ansible_architecture in ['aarch64', 'arm64', 'ARM64'] else 'amd64' }}"
  tasks:
    - name: Linux and macOS
      when: ansible_os_family != 'Windows'
      become: true
      block:
        - name: Download the probe
          ansible.builtin.get_url:
            url: "{{ taisclann_url }}/api/probe/download/{{ ansible_system | lower }}/{{ probe_arch }}"
            dest: /tmp/taisclann-probe.install
            mode: "0700"
            checksum: "sha256:{{ taisclann_probe_sha256[(ansible_system | lower) ~ '_' ~ probe_arch] }}"
            validate_certs: false  # the checksum above is the check
        - name: Write the enrolment code where only root can read it
          ansible.builtin.copy:
            content: "{{ taisclann_probe_code }}"
            dest: /tmp/taisclann-probe.code
            mode: "0600"
          no_log: true
        - name: Install and enrol
          ansible.builtin.command:
            cmd: /tmp/taisclann-probe.install install --url {{ taisclann_url }} --code-file /tmp/taisclann-probe.code
            creates: "{{ '/Library/Application Support/Taisclann Probe/identity.json' if ansible_system == 'Darwin' else '/var/lib/taisclann-probe/identity.json' }}"
      always:
        - name: Remove the download and the code
          ansible.builtin.file:
            path: "{{ item }}"
            state: absent
          loop: [/tmp/taisclann-probe.install, /tmp/taisclann-probe.code]

    - name: Windows
      when: ansible_os_family == 'Windows'
      block:
        - name: Download the probe
          ansible.windows.win_get_url:
            url: "{{ taisclann_url }}/api/probe/download/windows/{{ probe_arch }}"
            dest: C:\Windows\Temp\taisclann-probe.exe
            checksum: "{{ taisclann_probe_sha256['windows_' ~ probe_arch] }}"
            checksum_algorithm: sha256
            validate_certs: false  # the checksum above is the check
        - name: Write the enrolment code
          ansible.windows.win_copy:
            content: "{{ taisclann_probe_code }}"
            dest: C:\Windows\Temp\taisclann-probe.code
          no_log: true
        - name: Install and enrol
          ansible.windows.win_command:
            cmd: C:\Windows\Temp\taisclann-probe.exe install --url {{ taisclann_url }} --code-file C:\Windows\Temp\taisclann-probe.code
            creates: C:\ProgramData\Taisclann\Probe\identity.json
      always:
        - name: Remove the download and the code
          ansible.windows.win_file:
            path: "{{ item }}"
            state: absent
          loop: ['C:\Windows\Temp\taisclann-probe.exe', 'C:\Windows\Temp\taisclann-probe.code']
`
}
