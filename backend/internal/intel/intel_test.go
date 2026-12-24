package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestMatchProducts(t *testing.T) {
	cases := []struct {
		typ  string
		data map[string]any
		want string // slug/cycle, or "" for no match
	}{
		{"server", map[string]any{"os": "Windows Server 2019 Standard"}, "windows-server/2019"},
		{"server", map[string]any{"os": "Microsoft Windows Server 2012 R2 Datacenter"}, "windows-server/2012-r2"},
		{"server", map[string]any{"os": "Red Hat Enterprise Linux 9"}, "rhel/9"},
		{"server", map[string]any{"os": "RHEL", "osVersion": "8.9"}, "rhel/8"},
		{"server", map[string]any{"os": "Ubuntu 22.04.4 LTS"}, "ubuntu/22.04"},
		{"server", map[string]any{"os": "Ubuntu", "osVersion": "20.04"}, "ubuntu/20.04"},
		{"server", map[string]any{"os": "Debian GNU/Linux 12 (bookworm)"}, "debian/12"},
		{"server", map[string]any{"os": "CentOS Linux 7"}, "centos/7"},
		{"server", map[string]any{"os": "SUSE Linux Enterprise Server 15 SP5"}, "sles/15.5"},
		{"server", map[string]any{"os": "Amazon Linux 2"}, "amazon-linux/2"},
		{"server", map[string]any{"os": "Windows"}, ""},
		{"server", map[string]any{"os": "WindowsServer2022"}, "windows-server/2022"},
		{"database", map[string]any{"engine": "postgres", "engineVersion": "16.3"}, "postgresql/16"},
		{"database", map[string]any{"engine": "PostgreSQL", "engineVersion": "9.6.24"}, "postgresql/9.6"},
		{"database", map[string]any{"engine": "mysql", "engineVersion": "8.0.36"}, "mysql/8.0"},
		{"database", map[string]any{"engine": "aurora-mysql", "engineVersion": "5.7.mysql_aurora.2.11.2"}, "mysql/5.7"},
		{"database", map[string]any{"engine": "sqlserver-se", "engineVersion": "15.00.4355.3.v1"}, "mssqlserver/15.0"},
		{"database", map[string]any{"engine": "Microsoft SQL Server 2016"}, "mssqlserver/13.0"},
		{"database", map[string]any{"engine": "mariadb", "engineVersion": "10.11.6"}, "mariadb/10.11"},
		{"database", map[string]any{"engine": "Oracle Database", "engineVersion": "19c"}, "oracle-database/19"},
		{"application", map[string]any{"name": "Apache Tomcat", "version": "9.0.85"}, "tomcat/9"},
		{"application", map[string]any{"name": "Electronic Patient Record", "version": "2026.3"}, ""},
		{"cluster", map[string]any{"kind": "Kubernetes", "version": "1.31.2"}, "kubernetes/1.31"},
		{"cluster", map[string]any{"kind": "vSphere", "version": "8.0"}, ""},
		{"server", map[string]any{"os": "VMware ESXi", "osVersion": "7.0.3"}, "esxi/7.0"},
	}
	for _, c := range cases {
		p, ok := Match(c.typ, c.data)
		got := ""
		if ok {
			got = p.Slug + "/" + p.Cycle
		}
		if got != c.want {
			t.Errorf("%s %v: got %q, want %q", c.typ, c.data, got, c.want)
		}
	}
}

func TestParsing(t *testing.T) {
	cs, err := ParseEOL([]byte(`[{"cycle":"2012-r2","eol":"2023-10-10"},{"cycle":9.6,"eol":true},{"cycle":"22.04","eol":"2027-04-01"},{"cycle":"x","eol":false}]`))
	if err != nil || len(cs) != 4 || cs[1].Cycle != "9.6" || !cs[1].Ended || cs[0].EOL != "2023-10-10" || cs[3].Ended {
		t.Fatalf("eol: %+v %v", cs, err)
	}
	snap := &Snapshot{EOL: map[string][]Cycle{"windows-server": {{Cycle: "2012-R2", EOL: "2023-10-10"}}, "mysql": {{Cycle: "8.0", EOL: "2026-04-30"}}}}
	if c, ok := snap.Lookup(Product{Slug: "windows-server", Cycle: "2012-r2"}); !ok || c.EOL != "2023-10-10" {
		t.Fatal("cycle names should match whatever their case and punctuation")
	}
	if _, ok := snap.Lookup(Product{Slug: "mysql", Cycle: "8"}); !ok {
		t.Fatal("8 and 8.0 are the same cycle")
	}
	// As endoflife.date lists them: releases split by service pack.
	snap.EOL["mssqlserver"] = []Cycle{{Cycle: "13.0", EOL: "2018-01-09"}, {Cycle: "13.0-sp3", EOL: "2026-07-14"}, {Cycle: "13.0-sp2", EOL: "2022-10-11"}, {Cycle: "15.0", EOL: "2030-01-08"}}
	snap.EOL["windows-server"] = append(snap.EOL["windows-server"], Cycle{Cycle: "2008-r2-sp1", EOL: "2020-01-14"}, Cycle{Cycle: "2016", EOL: "2027-01-12"})
	p16, _ := Match("database", map[string]any{"engine": "Microsoft SQL Server 2016"})
	if c, ok := snap.Lookup(p16); !ok || c.EOL != "2026-07-14" || p16.Display() != "Microsoft SQL Server 2016" {
		t.Fatalf("SQL Server 2016 takes its latest service pack's date: %+v %v %q", c, ok, p16.Display())
	}
	w8, _ := Match("server", map[string]any{"os": "Windows Server 2008 R2 Enterprise"})
	if c, ok := snap.Lookup(w8); !ok || c.EOL != "2020-01-14" || w8.Display() != "Windows Server 2008 R2" {
		t.Fatalf("Windows Server 2008 R2 SP1: %+v %v %q", c, ok, w8.Display())
	}
	if c, _ := snap.Lookup(Product{Slug: "windows-server", Cycle: "2016"}); c.EOL != "2027-01-12" {
		t.Fatal("2016 is not 2016 R2 or a 2016-something else")
	}
	kev, ver, err := ParseKEV([]byte(`{"catalogVersion":"2027.01.02","vulnerabilities":[{"cveID":"cve-2021-44228","vendorProject":"Apache","product":"Log4j2","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"},{"cveID":"junk"}]}`))
	if err != nil || ver != "2027.01.02" || len(kev) != 1 || !kev["CVE-2021-44228"].Ransomware {
		t.Fatalf("kev: %v %v %v", kev, ver, err)
	}
	if _, _, err := ParseKEV([]byte(`{"vulnerabilities":[]}`)); err == nil {
		t.Fatal("an empty catalogue should be refused, not wipe the cache")
	}
	nvd, n, err := ParseNVD([]byte(`{"totalResults":2,"vulnerabilities":[
	  {"cve":{"id":"CVE-2023-1","published":"2023-02-01T10:00:00.000","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}},
	  {"cve":{"id":"CVE-2010-2","published":"2010-02-01T10:00:00.000","metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0},"baseSeverity":"MEDIUM"}]}}}]}`))
	if err != nil || n != 2 || nvd[0].Score != 9.8 || nvd[0].Severity != "CRITICAL" || nvd[1].Severity != "MEDIUM" || nvd[0].Published != "2023-02-01" {
		t.Fatalf("nvd: %+v %v", nvd, err)
	}
	if got := CVEsIn("CVE-2024-1, cve-2023-2;CVE-2022-3\nnot-one"); len(got) != 3 || got[1] != "CVE-2023-2" || got[2] != "CVE-2022-3" {
		t.Fatalf("cves: %v", got)
	}
}

func TestMatchString(t *testing.T) {
	cases := map[[2]string]string{
		{"cpe:2.3:a:apache:tomcat", "9.0.85"}:             "cpe:2.3:a:apache:tomcat:9.0.85:*:*:*:*:*:*:*",
		{"cpe:2.3:a:apache:tomcat:9.0.1:*:*:*", "9.0.85"}: "cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*",
		{"cpe:2.3:a:apache:tomcat", ""}:                   "",
		{"cpe:2.3:x:apache:tomcat", "1"}:                  "",
		{"apache tomcat", "1"}:                            "",
		{"cpe:2.3:a:apache:tomcat", "9 beta"}:             "",
	}
	for in, want := range cases {
		got, ok := MatchString(in[0], in[1])
		if got != want || ok != (want != "") {
			t.Errorf("%v: got %q %v, want %q", in, got, ok, want)
		}
	}
}

type fakeFeeds struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests []string
	apiKeys  []string
}

func newFakeFeeds(t *testing.T) *fakeFeeds {
	f := &fakeFeeds{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.Path+"?"+r.URL.RawQuery)
		f.apiKeys = append(f.apiKeys, r.Header.Get("apiKey"))
		f.mu.Unlock()
		switch {
		case r.URL.Path == "/kev.json":
			_, _ = w.Write([]byte(`{"catalogVersion":"1","vulnerabilities":[{"cveID":"CVE-2021-44228","dueDate":"2021-12-24"}]}`))
		case r.URL.Path == "/eol/rhel.json":
			_, _ = w.Write([]byte(`[{"cycle":"7","eol":"2024-06-30"},{"cycle":"9","eol":"2032-05-31"}]`))
		case r.URL.Path == "/eol/nonesuch.json":
			http.NotFound(w, r)
		case r.URL.Path == "/nvd/cves/2.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": 1, "vulnerabilities": []any{map[string]any{"cve": map[string]any{
				"id": "CVE-2024-" + strings.ReplaceAll(r.URL.Query().Get("virtualMatchString"), ":", ""), "metrics": map[string]any{
					"cvssMetricV31": []any{map[string]any{"cvssData": map[string]any{"baseScore": 7.5, "baseSeverity": "HIGH"}}}}}}}})
		case r.URL.Path == "/nvd/cpes/2.0":
			_ = json.NewEncoder(w).Encode(map[string]any{"products": []any{
				map[string]any{"cpe": map[string]any{"cpeName": "cpe:2.3:a:apache:tomcat:9.0.85:*:*:*:*:*:*:*", "titles": []any{map[string]any{"title": "Apache Software Foundation Tomcat 9.0.85", "lang": "en"}}}},
				map[string]any{"cpe": map[string]any{"cpeName": "cpe:2.3:a:apache:tomcat:9.0.86:*:*:*:*:*:*:*"}},
				map[string]any{"cpe": map[string]any{"cpeName": "cpe:2.3:a:apache:old:1:*:*:*:*:*:*:*", "deprecated": true}},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func TestRefresh(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	f := newFakeFeeds(t)
	now := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	var waits []time.Duration
	feeds := Feeds{Store: st, Sleep: func(d time.Duration) { waits = append(waits, d) }, Now: func() time.Time { return now }}

	// Off by default: nothing is fetched.
	if got := feeds.Refresh(ctx, []string{"rhel"}, nil); len(got) != 0 || len(f.requests) != 0 {
		t.Fatalf("feeds should be off by default: %v %v", got, f.requests)
	}
	if _, err := SaveSettings(ctx, st, Settings{KEV: true, EOL: true, NVD: true, KEVURL: "http://idp.example.org/kev"}, false, "t"); err == nil {
		t.Fatal("a plain http mirror elsewhere should be refused")
	}
	set, err := SaveSettings(ctx, st, Settings{KEV: true, EOL: true, NVD: true, KEVURL: f.srv.URL + "/kev.json",
		EOLURL: f.srv.URL + "/eol", NVDURL: f.srv.URL + "/nvd"}, false, "t")
	if err != nil || set.HasNVDKey {
		t.Fatal(err)
	}
	cpes := []string{"cpe:2.3:a:apache:tomcat:9.0.85:*:*:*:*:*:*:*", "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"}
	got := feeds.Refresh(ctx, []string{"rhel", "nonesuch"}, cpes)
	if !got["kev"].OK || got["eol"].OK || !strings.Contains(got["eol"].Detail, "1 of 2") || !got["nvd"].OK {
		t.Fatalf("status: %+v", got)
	}
	if len(waits) != 1 || waits[0] != 6500*time.Millisecond {
		t.Fatalf("without an API key, NVD requests are spaced 6.5 seconds apart: %v", waits)
	}
	snap, _ := Load(ctx, st)
	if len(snap.KEV) != 1 || len(snap.EOL["rhel"]) != 2 || len(snap.NVD[cpes[0]]) != 1 {
		t.Fatalf("cached: %+v", snap)
	}
	// Within a week, the NVD is not asked again; with a key, it is asked faster.
	f.requests = nil
	_, _ = SaveSettings(ctx, st, Settings{KEV: true, EOL: true, NVD: true, KEVURL: f.srv.URL + "/kev.json", EOLURL: f.srv.URL + "/eol",
		NVDURL: f.srv.URL + "/nvd", NVDAPIKey: "nvd-key"}, false, "t")
	feeds.Refresh(ctx, []string{"rhel"}, cpes)
	for _, r := range f.requests {
		if strings.HasPrefix(r, "/nvd/") {
			t.Fatalf("NVD asked again within a week: %v", f.requests)
		}
	}
	now = now.AddDate(0, 0, 8)
	waits, f.apiKeys = nil, nil
	feeds.Refresh(ctx, nil, cpes)
	if len(waits) != 1 || waits[0] != 700*time.Millisecond || f.apiKeys[len(f.apiKeys)-1] != "nvd-key" {
		t.Fatalf("with a key: waits %v, keys %v", waits, f.apiKeys)
	}
	// The key is kept when settings are saved without it, and never shown.
	set, _ = SaveSettings(ctx, st, Settings{KEV: true, NVD: true, NVDURL: f.srv.URL + "/nvd"}, false, "t")
	if !set.HasNVDKey {
		t.Fatal("the key should be kept")
	}
	b, _ := json.Marshal(set)
	if strings.Contains(string(b), "nvd-key") {
		t.Fatal("the key must never be returned")
	}
	// CPE search: products, not versions; deprecated ones left out.
	ps, err := feeds.SearchCPE(ctx, "tomcat")
	if err != nil || len(ps) != 1 || ps[0].CPE != "cpe:2.3:a:apache:tomcat" || ps[0].Title != "Apache Software Foundation Tomcat" {
		t.Fatalf("cpe search: %+v %v", ps, err)
	}
	// Offline: nothing fetched, the cache still used.
	_, _ = SaveSettings(ctx, st, Settings{KEV: true, Offline: true}, false, "t")
	f.requests = nil
	if got := feeds.Refresh(ctx, []string{"rhel"}, cpes); len(got) != 0 || len(f.requests) != 0 {
		t.Fatalf("offline should fetch nothing: %v", f.requests)
	}
	if s, _ := LoadEnabled(ctx, st); len(s.KEV) != 1 || len(s.EOL) != 0 {
		t.Fatal("only the feeds that are on are used")
	}
}
