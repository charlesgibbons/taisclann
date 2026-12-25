package probe

import (
	"strings"
	"testing"
)

func TestDeployPackages(t *testing.T) {
	w := WindowsInstaller("https://t.example.org", "ab12", "")
	if !strings.Contains(w, "[string]$Url = 'https://t.example.org'") || !strings.Contains(w, "[string]$CertSha256 = 'ab12'") || !strings.Contains(w, "$env:TAISCLANN_PROBE_CODE") {
		t.Fatal(w[:600])
	}
	if w2 := WindowsInstaller("https://t", "", "tcpe_x.y"); !strings.Contains(w2, "[string]$Code = 'tcpe_x.y'") {
		t.Fatal("code not filled")
	}
	r := RemotingScript("https://t.example.org", "ab12", CodePlaceholder)
	if !strings.Contains(r, "$code = '"+CodePlaceholder+"'") || !strings.Contains(r, "ArgumentList = @($code, 'https://t.example.org', 'ab12', [bool]$Force)") || strings.Count(r, "'@)") != 1 {
		t.Fatal(r)
	}
	a := AnsiblePlaybook("https://t.example.org", map[string]string{"linux/amd64": "aa", "windows/amd64": "bb"})
	if !strings.Contains(a, "linux_amd64: aa") || !strings.Contains(a, "windows_amd64: bb") || !strings.Contains(a, "no_log: true") {
		t.Fatal(a)
	}
}
