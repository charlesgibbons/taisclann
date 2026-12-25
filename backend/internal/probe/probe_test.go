package probe

import (
	"strings"
	"testing"
)

func TestParseProcNetTCP(t *testing.T) {
	in := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0500000A:D2F0 0600000A:1538 01 00000000:00000000 02:00000A2A 00000000  1000        0 1003 2 0000000000000000 20 4 30 10 -1
   3: 0500000A:0016 0700000A:E1A4 01 00000000:00000000 02:00000A2A 00000000     0        0 1004 2 0000000000000000 20 4 30 10 -1
   4: 0500000A:D2F2 0600000A:1538 06 00000000:00000000 02:00000A2A 00000000  1000        0 0 2 0000000000000000 20 4 30 10 -1
`
	socks := ParseProcNetTCP(strings.NewReader(in))
	if len(socks) != 4 {
		t.Fatalf("got %d sockets: %+v", len(socks), socks)
	}
	if socks[0].LocalIP != "0.0.0.0" || socks[0].LocalPort != 22 || socks[0].State != "LISTEN" {
		t.Fatalf("listener: %+v", socks[0])
	}
	if socks[1].LocalIP != "127.0.0.1" || socks[1].LocalPort != 5432 {
		t.Fatalf("loopback listener: %+v", socks[1])
	}
	if socks[2].RemoteIP != "10.0.0.6" || socks[2].RemotePort != 5432 || socks[2].State != "ESTABLISHED" {
		t.Fatalf("connection: %+v", socks[2])
	}
	socks[2].Process = "java"
	ls, cs := Classify(socks)
	if len(ls) != 2 || ls[1].Public() || !ls[0].Public() {
		t.Fatalf("listeners: %+v", ls)
	}
	// The inbound SSH session (local port 22 listens) is left out.
	if len(cs) != 1 || cs[0].RemoteIP != "10.0.0.6" || cs[0].Process != "java" {
		t.Fatalf("connections: %+v", cs)
	}
}

func TestParseProcNetTCP6(t *testing.T) {
	in := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1
   1: 0000000000000000FFFF00000500000A:01BB 0000000000000000FFFF00000900000A:C350 01 00000000:00000000 00:00000000 00000000     0        0 2002 1
`
	socks := ParseProcNetTCP(strings.NewReader(in))
	if len(socks) != 2 || socks[0].LocalIP != "::" || socks[0].LocalPort != 443 || socks[1].LocalIP != "10.0.0.5" || socks[1].RemoteIP != "10.0.0.9" {
		t.Fatalf("%+v", socks)
	}
}

func TestParseLsof(t *testing.T) {
	in := "p101\ncnginx\nf6\nn*:80\nTST=LISTEN\nf7\nn127.0.0.1:8080\nTST=LISTEN\np202\ncjava\nf9\nn10.0.0.5:50000->10.0.0.6:5432\nTST=ESTABLISHED\nf10\nn[::1]:6000->[::1]:6001\nTST=ESTABLISHED\n"
	ls, cs := Classify(ParseLsof(strings.NewReader(in)))
	if len(ls) != 2 || ls[0].Port != 80 || ls[0].Address != "0.0.0.0" || ls[0].Process != "nginx" {
		t.Fatalf("listeners %+v", ls)
	}
	if len(cs) != 1 || cs[0].RemoteIP != "10.0.0.6" || cs[0].Process != "java" {
		t.Fatalf("connections %+v", cs)
	}
}

func TestPackages(t *testing.T) {
	dpkg := ParseTabbed(strings.NewReader("bash\t5.2.21-2ubuntu4\tinstall ok installed\nold\t1.0\tdeinstall ok config-files\nheld\t2.0\thold ok installed\n"), "dpkg")
	if len(dpkg) != 2 || dpkg[0].Name != "bash" || dpkg[1].Name != "held" {
		t.Fatalf("dpkg %+v", dpkg)
	}
	rpm := ParseTabbed(strings.NewReader("openssl\t3.0.7-27.el9\nkernel\t5.14.0-427.el9\n"), "rpm")
	if len(rpm) != 2 || rpm[0].Version != "3.0.7-27.el9" {
		t.Fatalf("rpm %+v", rpm)
	}
	apk := ParseApk(strings.NewReader("musl-1.2.4-r2\nca-certificates-bundle-20240226-r0\nWARNING: x\n"))
	if len(apk) != 2 || apk[0].Name != "musl" || apk[0].Version != "1.2.4-r2" || apk[1].Name != "ca-certificates-bundle" {
		t.Fatalf("apk %+v", apk)
	}
	for in, want := range map[string]string{"1:10.11.6-0+deb12u1": "10.11.6", "16.4-1.el9": "16.4", "7.0.15": "7.0.15", "2:8.2p1-4ubuntu0.11": "8.2p1"} {
		if got := UpstreamVersion(in); got != want {
			t.Errorf("UpstreamVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPatchParsers(t *testing.T) {
	apt := "NOTE: This is only a simulation!\nInst libssl3 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\nInst tzdata [2024a] (2024b Ubuntu:24.04/noble-updates [all])\nConf libssl3 (3.0.13)\n"
	if p, s := ParseAptSimulate(strings.NewReader(apt)); p != 2 || s != 1 {
		t.Fatalf("apt %d %d", p, s)
	}
	list := "Last metadata expiration check: 0:10:00 ago.\nRHSA-2024:1234 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\nRHSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-28.el9.x86_64\nRHSA-2024:2000 Moderate/Sec.  curl-7.76.1-29.el9.x86_64\n"
	if n := ParseDnfList(strings.NewReader(list)); n != 3 {
		t.Fatalf("dnf list %d", n)
	}
	twice := "RHSA-2024:1 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\nRHSA-2024:2 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\nRHSA-2024:2 Important/Sec. python3-libs-3.9.18-3.el9.x86_64\n"
	if n := ParseDnfList(strings.NewReader(twice)); n != 2 {
		t.Fatalf("a package in two advisories counts once: %d", n)
	}
	check := "\nopenssl.x86_64   1:3.0.7-28.el9   baseos\ncurl.x86_64      7.76.1-29.el9    baseos\nObsoleting Packages\n"
	if n := ParseDnfList(strings.NewReader(check)); n != 2 {
		t.Fatalf("check-update %d", n)
	}
	info := "  Update ID: RHSA-2024:1234\n       CVEs: CVE-2024-0727\n           : CVE-2023-6237, CVE-2024-0727\nSeverity: Important\n"
	if c := ParseDnfUpdateinfo(strings.NewReader(info)); len(c) != 2 || c[0] != "CVE-2024-0727" {
		t.Fatalf("cves %v", c)
	}
	if d := ParseRpmLast(strings.NewReader("kernel-5.14.0-427.el9.x86_64               Tue 12 Nov 2024 09:12:33 AM UTC\n")); d != "2024-11-12" {
		t.Fatalf("rpm last %q", d)
	}
	if d := ParseDpkgLog(strings.NewReader("2024-12-01 10:00:00 status installed x\n2024-12-03 06:12:01 upgrade libssl3:amd64 3.0.13 3.0.14\n2024-11-30 06:12:01 install y\n")); d != "2024-12-03" {
		t.Fatalf("dpkg log %q", d)
	}
	su := "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sonoma 14.7.2-23H311\n\tTitle: macOS Sonoma 14.7.2, Version: 14.7.2, Size: 1734000KiB, Recommended: YES, Action: restart,\n* Label: Safari18.2SonomaAuto-18.2\n\tTitle: Safari, Version: 18.2, Size: 196000KiB, Recommended: YES,\n"
	if p, s, r := ParseSoftwareUpdate(strings.NewReader(su)); p != 2 || s != 1 || !r {
		t.Fatalf("softwareupdate %d %d %v", p, s, r)
	}
}

func TestServicesAndOS(t *testing.T) {
	sc := ParseSystemctl(strings.NewReader("cron.service loaded active running Regular background program processing daemon\nnginx.service loaded active running A high performance web server\n"))
	if len(sc) != 2 || sc[1] != "nginx" {
		t.Fatalf("systemctl %v", sc)
	}
	lc := ParseLaunchctl(strings.NewReader("PID\tStatus\tLabel\n123\t0\tcom.apple.Finder\n-\t0\tcom.example.idle\n456\t0\tcom.example.agent\n"))
	if len(appleServices(lc)) != 1 {
		t.Fatalf("launchctl %v", lc)
	}
	osr := ParseOSRelease(strings.NewReader("NAME=\"Rocky Linux\"\nVERSION=\"9.4 (Blue Onyx)\"\nID=rocky\n"))
	if osr["NAME"] != "Rocky Linux" || osr["VERSION"] != "9.4 (Blue Onyx)" {
		t.Fatalf("os-release %v", osr)
	}
	if g := ParseMeminfo(strings.NewReader("MemTotal:       16303056 kB\n")); g != 15.5 {
		t.Fatalf("meminfo %v", g)
	}
	uuid, serial := ParseIoreg(strings.NewReader(`    "IOPlatformSerialNumber" = "C02XK0AAJGH5"
    "IOPlatformUUID" = "1A2B3C4D-0000-1111-2222-333344445555"`))
	if uuid == "" || serial != "C02XK0AAJGH5" {
		t.Fatalf("ioreg %q %q", uuid, serial)
	}
	if d := ParseBoottime("{ sec = 1734000000, usec = 0 } Thu Dec 12 10:40:00 2024"); d != "2024-12-12" {
		t.Fatalf("boottime %q", d)
	}
	apps := ParseApplications([]byte(`{"SPApplicationsDataType":[{"_name":"Safari","obtained_from":"apple","version":"18.2"},{"_name":"Google Chrome","obtained_from":"identified_developer","version":"131.0.6778.86","path":"/Applications/Google Chrome.app"}]}`))
	if len(apps) != 1 || apps[0].Name != "Google Chrome" {
		t.Fatalf("apps %+v", apps)
	}
	if d := ParseInstallHistory([]byte(`{"SPInstallHistoryDataType":[{"_name":"a","install_date":"2024-10-01T10:00:00Z"},{"_name":"b","install_date":"2024-12-02T10:00:00Z"}]}`)); d != "2024-12-02" {
		t.Fatalf("install history %q", d)
	}
}

func TestApplyWindows(t *testing.T) {
	// Windows PowerShell writes a one-item list as the item itself.
	raw := `{"warnings":[],"machineGuid":"6b4f1f6e-0000-4000-8000-000000000001","caption":"Microsoft Windows Server 2019 Standard","version":"10.0.17763","displayVersion":"","ubr":"6414","lastBoot":"2024-12-01","memory":17179869184,"manufacturer":"VMware, Inc.","model":"VMware7,1","serial":"VMware-56 4d 12","assetTag":"No Asset Tag","domain":"corp.example.org","partOfDomain":true,"services":"W3SVC","sockets":[{"s":"Listen","la":"0.0.0.0","lp":3389,"ra":"0.0.0.0","rp":0,"n":"svchost"},{"s":"Listen","la":"::","lp":443,"ra":"::","rp":0,"n":"System"},{"s":"Established","la":"10.1.0.4","lp":50111,"ra":"10.1.0.9","rp":1433,"n":"w3wp"}],"software":{"n":"Google Chrome","v":"131.0.6778.86","p":"Google LLC"},"pending":3,"pendingSecurity":2,"cves":["CVE-2024-38063","CVE-2024-43451"],"lastPatched":"2024-11-14","rebootRequired":true}`
	r := Report{Hostname: "web01", Patch: Patch{Pending: -1, PendingSecurity: -1}}
	if err := ApplyWindows([]byte("\ufeff"+raw), &r); err != nil {
		t.Fatal(err)
	}
	if r.OS != "Windows Server 2019 Standard" || r.OSVersion != "(build 10.0.17763.6414)" || r.Kind != "Virtual machine" || r.Serial != "" {
		t.Fatalf("host %+v", r)
	}
	if r.FQDN != "web01.corp.example.org" || r.MemoryGB != 16 || len(r.Services) != 1 || len(r.Software) != 1 {
		t.Fatalf("details %+v", r)
	}
	if len(r.Listeners) != 2 || len(r.Connections) != 1 || r.Connections[0].RemotePort != 1433 {
		t.Fatalf("sockets %+v %+v", r.Listeners, r.Connections)
	}
	if r.Patch.PendingSecurity != 2 || len(r.Patch.CVEs) != 2 || r.Patch.RebootRequired == nil || !*r.Patch.RebootRequired {
		t.Fatalf("patch %+v", r.Patch)
	}
	if r.HostID != HostIDFrom("6B4F1F6E-0000-4000-8000-000000000001") {
		t.Fatal("host ID should not depend on case")
	}
}

func TestItems(t *testing.T) {
	yes := true
	r := Report{HostID: "0123456789abcdef0123", Hostname: "db01", FQDN: "db01.corp.example.org", IPs: []string{"10.0.0.6", "10.9.0.6"},
		OS: "Rocky Linux", OSVersion: "9.4", CollectedAt: "2026-12-25T10:00:00Z", Serial: "ABC123",
		Listeners:   []Listener{{Port: 5432, Address: "0.0.0.0", Process: "postgres"}, {Port: 22, Address: "0.0.0.0", Process: "sshd"}, {Port: 5432, Address: "::", Process: "postgres"}},
		Connections: []Connection{{RemoteIP: "10.0.0.7", RemotePort: 443}, {RemoteIP: "10.0.0.7", RemotePort: 8443}, {RemoteIP: "10.9.0.6", RemotePort: 1}},
		Software:    []Software{{Name: "postgresql16-server", Version: "16.4-1PGDG.rhel9", Source: "rpm"}, {Name: "bash", Version: "5.1.8-9.el9", Source: "rpm"}},
		Patch:       Patch{Manager: "dnf", Pending: 4, PendingSecurity: 2, CVEs: []string{"CVE-2024-2"}, RebootRequired: &yes, LastPatched: "2026-12-01"},
	}
	items := Items(r)
	if len(items) != 2 {
		t.Fatalf("want a server and a database, got %d", len(items))
	}
	h := items[0]
	if h.Key != "host:0123456789abcdef0123" || h.Data["ipAddress"] != "10.0.0.6" || h.Data["missingUpdates"] != 2 || h.Data["rebootRequired"] != "Yes" || h.Data["patchStatus"] != "Behind" {
		t.Fatalf("host %+v", h.Data)
	}
	if h.Match[0].Field != "serialNumber" || h.Match[1].Value != "db01" {
		t.Fatalf("match %+v", h.Match)
	}
	if !strings.Contains(h.Data["software"].(string), "bash | 5.1.8-9.el9 | rpm") || h.Data["listeningPorts"] != "22/tcp 0.0.0.0 sshd\n5432/tcp 0.0.0.0 postgres\n5432/tcp :: postgres" {
		t.Fatalf("lines %q / %q", h.Data["software"], h.Data["listeningPorts"])
	}
	// One dependency per other server, naming the ports; none on itself.
	if len(h.Relations) != 1 || h.Relations[0].ToMatch[0].Value != "10.0.0.7" || h.Relations[0].Via != "443/tcp, 8443/tcp" {
		t.Fatalf("relations %+v", h.Relations)
	}
	db := items[1]
	if db.Type != "database" || db.Data["engine"] != "PostgreSQL" || db.Data["engineVersion"] != "16.4" || db.Relations[0].ToKey != h.Key || !strings.HasPrefix(db.Key, h.Key+":") {
		t.Fatalf("database %+v", db)
	}
	req := IngestRequest(r)
	if req["keyPrefix"] != h.Key || req["complete"] != true {
		t.Fatalf("request %+v", req)
	}
}

func TestScheduleFiles(t *testing.T) {
	u := ServiceUnit("/usr/local/bin/taisclann-probe", " '/srv/probe state'")
	if !strings.Contains(u, "ExecStart=/usr/local/bin/taisclann-probe check '/srv/probe state'") || !strings.Contains(u, "NoNewPrivileges=yes") {
		t.Fatal(u)
	}
	if tm := TimerUnit(CheckEvery); !strings.Contains(tm, "OnUnitActiveSec=900s") || !strings.Contains(tm, "RandomizedDelaySec") {
		t.Fatal(tm)
	}
	if pl := LaunchdPlist("/usr/local/bin/taisclann-probe", []string{"--dir", "/x"}, 3600e9); !strings.Contains(pl, "<string>check</string><string>--dir</string><string>/x</string>") || !strings.Contains(pl, "<integer>3600</integer>") {
		t.Fatal(pl)
	}
	if _, _, _, err := ParseEnrolCode("tcpj_x.y"); err == nil {
		t.Fatal("wrong prefix accepted")
	}
	if id, sec, pin, err := ParseEnrolCode(" tcpe_k.s.sha256-p "); err != nil || id != "k" || sec != "s" || pin != "sha256-p" {
		t.Fatal(id, sec, pin, err)
	}
}
