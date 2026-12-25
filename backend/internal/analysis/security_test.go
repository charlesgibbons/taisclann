package analysis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/intel"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestSecurityFindings(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	now := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	mk := func(typ, id string, data map[string]any) {
		if _, err := st.Create(ctx, typ, id, data, "test"); err != nil {
			t.Fatal(err)
		}
	}
	mk("server", "s1", map[string]any{"name": "epr-app", "os": "Red Hat Enterprise Linux 7", "missingUpdates": 12.0, "missingUpdateCves": 30.0,
		"lastPatched": "2026-08-01", "cves": "CVE-2021-44228, CVE-2020-0001"})
	mk("server", "s2", map[string]any{"name": "web", "os": "Ubuntu 22.04", "missingUpdates": 0.0, "lastPatched": "2026-12-20"})
	mk("server", "s3", map[string]any{"name": "old-but-dated", "os": "Red Hat Enterprise Linux 7", "supportEnd": "2028-06-30", "lastPatched": "2026-10-20"})
	mk("database", "d1", map[string]any{"name": "pharmacy-db", "engine": "mysql", "engineVersion": "8.0.36", "publiclyAccessible": "Yes"})
	mk("application", "a1", map[string]any{"name": "Java Runtime Environment", "publicExploit": "Yes", "exposedDevices": 40.0})
	mk("application", "a2", map[string]any{"name": "Apache Tomcat", "version": "9.0.85", "cpe": "cpe:2.3:a:apache:tomcat"})

	byRule := func(fs []Finding) map[string]Finding {
		m := map[string]Finding{}
		for _, f := range fs {
			m[f.Rule+":"+f.DocID] = f
		}
		return m
	}
	// Without the feeds: only the discovered facts.
	fs, err := Hygiene{Now: func() time.Time { return now }}.Run(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	m := byRule(fs)
	if m["server-missing-updates:s1"].Severity != High || m["server-patch-age:s1"].Severity != High || m["server-patch-age:s3"].Severity != Medium {
		t.Fatalf("server findings: %+v", m)
	}
	if _, ok := m["server-missing-updates:s2"]; ok {
		t.Fatal("a server missing nothing is fine")
	}
	if _, ok := m["server-patch-age:s2"]; ok {
		t.Fatal("a server patched this month is fine")
	}
	if m["db-public:d1"].Severity != High || m["software-public-exploit:a1"].Severity != High {
		t.Fatalf("public database and exploit: %+v", m)
	}
	for k := range m {
		if k == "known-exploited-vulnerability:s1" || k == "eol-ended:s1" {
			t.Fatal("no feed findings without the feeds")
		}
	}

	snap := &intel.Snapshot{
		KEV: map[string]intel.KEVEntry{"CVE-2021-44228": {DueDate: "2021-12-24", Ransomware: true}, "CVE-2024-9999": {DueDate: "2024-05-01"}},
		EOL: map[string][]intel.Cycle{"rhel": {{Cycle: "7", EOL: "2024-06-30"}}, "ubuntu": {{Cycle: "22.04", EOL: "2027-04-01"}},
			"mysql": {{Cycle: "8.0", EOL: "2026-04-30"}}},
		NVD: map[string][]intel.CVE{"cpe:2.3:a:apache:tomcat:9.0.85:*:*:*:*:*:*:*": {{ID: "CVE-2024-9999", Score: 9.8}, {ID: "CVE-2024-1", Score: 5}}},
	}
	fs, _ = Hygiene{Now: func() time.Time { return now }, Intel: snap}.Run(ctx, st)
	m = byRule(fs)
	if f := m["known-exploited-vulnerability:s1"]; f.Severity != High || f.Detail == "" {
		t.Fatalf("KEV from recorded CVEs: %+v", f)
	}
	if _, ok := m["known-exploited-vulnerability:a2"]; !ok {
		t.Fatal("KEV from the NVD's CVEs for the item's CPE")
	}
	if m["eol-ended:s1"].Severity != High || m["eol-soon:s2"].Severity != Medium || m["eol-ended:d1"].Severity != High {
		t.Fatalf("end of life: %+v", m)
	}
	if _, ok := m["eol-ended:s3"]; ok {
		t.Fatal("an item with its own support date uses that, not the feed")
	}
	if f := m["published-vulnerabilities:a2"]; f.Severity != High || f.Title != "2 published vulnerabilities in this version" {
		t.Fatalf("NVD: %+v", f)
	}
	products, cpes, err := IntelNeeds(ctx, st)
	if err != nil || len(cpes) != 1 || len(products) != 4 {
		t.Fatalf("needs: %v %v %v", products, cpes, err)
	}
}

// What the probe reports about a server: patch state, exposed services and
// the software installed on it.
func TestProbeFindings(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	now := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	mk := func(id string, data map[string]any) {
		data["name"] = id
		if _, err := st.Create(ctx, "server", id, data, "test"); err != nil {
			t.Fatal(err)
		}
	}
	mk("win", map[string]any{"os": "Windows Server 2022 Standard", "updateManager": "windows-update", "missingUpdates": 2.0, "rebootRequired": "Yes",
		"listeningPorts": "135/tcp 0.0.0.0 svchost\n445/tcp 0.0.0.0 System\n3389/tcp 0.0.0.0 svchost\n5985/tcp 0.0.0.0 System",
		"software":       "Google Chrome | 120.0.6099.71 | windows\nPython 3.8.10 (64-bit) | 3.8.10150.0 | windows\nMicrosoft Visual C++ 2015 Redistributable | 14.0.24215 | windows"})
	mk("lnx", map[string]any{"os": "Ubuntu", "osVersion": "22.04.5 LTS", "updateManager": "apt", "missingUpdates": 0.0, "rebootRequired": "No",
		"listeningPorts": "22/tcp 0.0.0.0 sshd\n6379/tcp 127.0.0.1 redis-server\n5432/tcp 10.0.0.6 postgres",
		"software":       "python3.8 | 3.8.10-0ubuntu1~20.04.13 | dpkg\nopenssl | 3.0.2-0ubuntu1.18 | dpkg"})
	mk("redis", map[string]any{"listeningPorts": "6379/tcp 0.0.0.0 redis-server"})

	byRule := func(fs []Finding) map[string]Finding {
		m := map[string]Finding{}
		for _, f := range fs {
			m[f.Rule+":"+f.DocID] = f
		}
		return m
	}
	fs, _ := Hygiene{Now: func() time.Time { return now }}.Run(ctx, st)
	m := byRule(fs)
	if f := m["server-missing-updates:win"]; f.Severity != Medium || !contains(f.Detail, "Windows Update") {
		t.Fatalf("missing updates: %+v", f)
	}
	if m["server-restart-needed:win"].Severity != Low {
		t.Fatal("restart needed")
	}
	if _, ok := m["server-restart-needed:lnx"]; ok {
		t.Fatal("no restart needed")
	}
	if f := m["server-exposed-service:win"]; f.Severity != Medium || !contains(f.Detail, "Remote Desktop listens on port 3389 on every interface (svchost)") || !contains(f.Detail, "SMB") || contains(f.Detail, "5985") {
		t.Fatalf("exposed: %+v", f)
	}
	// Loopback is fine; a database on one internal address is still named.
	if f := m["server-exposed-service:lnx"]; contains(f.Detail, "Redis") || !contains(f.Detail, "PostgreSQL listens on port 5432 on 10.0.0.6") {
		t.Fatalf("exposed lnx: %+v", f)
	}
	if m["server-exposed-service:redis"].Severity != High {
		t.Fatal("Redis on every interface answers without a password by default")
	}

	snap := &intel.Snapshot{
		KEV: map[string]intel.KEVEntry{"CVE-2024-0519": {DueDate: "2024-02-07"}},
		EOL: map[string][]intel.Cycle{"python": {{Cycle: "3.8", EOL: "2024-10-07"}}, "windows-server": {{Cycle: "2022", EOL: "2031-10-14"}}},
		NVD: map[string][]intel.CVE{"cpe:2.3:a:google:chrome:120.0.6099.71:*:*:*:*:*:*:*": {{ID: "CVE-2024-0519", Score: 8.8}}},
	}
	fs, _ = Hygiene{Now: func() time.Time { return now }, Intel: snap}.Run(ctx, st)
	m = byRule(fs)
	if f := m["software-eol-ended:win"]; f.Severity != High || !contains(f.Detail, "Python 3.8") {
		t.Fatalf("software end of life: %+v", f)
	}
	if f := m["software-published-vulnerabilities:win"]; f.Severity != Medium || !contains(f.Detail, "Google Chrome 120.0.6099.71: 1, worst CVE-2024-0519") {
		t.Fatalf("software NVD: %+v", f)
	}
	if _, ok := m["known-exploited-vulnerability:win"]; !ok {
		t.Fatal("KEV from installed software's CVEs")
	}
	// Distribution packages are left to the distribution's updates.
	for _, r := range []string{"software-eol-ended:lnx", "software-published-vulnerabilities:lnx"} {
		if _, ok := m[r]; ok {
			t.Fatalf("%s from distribution packages", r)
		}
	}
	products, cpes, _ := IntelNeeds(ctx, st)
	if !slicesContains(products, "python") || !slicesContains(cpes, "cpe:2.3:a:google:chrome:120.0.6099.71:*:*:*:*:*:*:*") {
		t.Fatalf("needs %v %v", products, cpes)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
