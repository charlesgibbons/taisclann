package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
)

func TestSecurityData(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.intelSleep = func(time.Duration) {}
	ctx := context.Background()

	// A server the feeds will have something to say about.
	if _, err := srv.Store.Create(ctx, "server", "", map[string]any{"name": "old-rhel", "os": "Red Hat Enterprise Linux 7",
		"cves": "CVE-2021-44228"}, "test"); err != nil {
		t.Fatal(err)
	}
	ruleCount := func(rule string) int {
		code, body := admin.do("GET", "/api/findings", nil)
		if code != 200 {
			t.Fatalf("findings: %d", code)
		}
		return strings.Count(string(body), `"rule":"`+rule+`"`)
	}
	if ruleCount("known-exploited-vulnerability") != 0 {
		t.Fatal("no feed findings while the feeds are off")
	}

	// Offline: import files by hand.
	admin.json("PUT", "/api/intel/settings", map[string]any{"kev": true, "eol": true, "offline": true}, 200)
	post := func(path string, body string, want int) {
		req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", admin.csrf)
		resp, err := admin.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("POST %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	post("/api/intel/import?kind=kev", `{"catalogVersion":"1","vulnerabilities":[{"cveID":"CVE-2021-44228","dueDate":"2021-12-24"}]}`, 200)
	post("/api/intel/import?kind=eol&product=rhel", `[{"cycle":"7","eol":"2024-06-30"}]`, 200)
	post("/api/intel/import?kind=eol&product=../etc", `[{"cycle":"7","eol":"2024-06-30"}]`, 400)
	post("/api/intel/import?kind=kev", `not json`, 400)
	if ruleCount("known-exploited-vulnerability") != 1 || ruleCount("eol-ended") != 1 {
		t.Fatal("imported feeds should raise findings")
	}
	admin.json("POST", "/api/intel/refresh", nil, 400) // offline: nothing to fetch

	// Online, from a mirror, with an NVD key that is never shown.
	var calls atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"catalogVersion":"2","vulnerabilities":[{"cveID":"CVE-2021-44228","dueDate":"2021-12-24"},{"cveID":"CVE-2024-1","dueDate":"2024-02-01"}]}`))
	}))
	t.Cleanup(feed.Close)
	st := admin.json("PUT", "/api/intel/settings", map[string]any{"kev": true, "nvd": false, "kevUrl": feed.URL + "/kev.json", "nvdApiKey": "secret-nvd-key"}, 200)
	if code, body := admin.do("GET", "/api/intel", nil); code != 200 || strings.Contains(string(body), "secret-nvd-key") || !strings.Contains(string(body), `"hasNvdApiKey":true`) {
		t.Fatalf("the API key must never be returned: %s", body)
	}
	_ = st
	admin.json("POST", "/api/intel/refresh", nil, 202)
	// The refresh runs in the background: wait for it to fetch and finish
	// (waiting only while it runs could look before it has started).
	for i := 0; i < 250 && (calls.Load() == 0 || intelRunning.Load()); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("refresh fetched %d times", n)
	}
	status := admin.json("GET", "/api/intel", nil, 200)
	if status["cached"].(map[string]any)["kev"] != 2.0 {
		t.Fatalf("status: %v", status)
	}
	if ruleCount("eol-ended") != 0 {
		t.Fatal("end-of-life findings stop when that feed is turned off")
	}
	// Only settings managers see or change the feeds.
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "displayName": "V", "roles": []string{"viewer"}, "password": "viewer password 12"}, 201)
	v := newClient(t, ts)
	v.json("POST", "/api/auth/login", map[string]any{"email": "v@example.org", "password": "viewer password 12"}, 200)
	v.refreshCSRF()
	v.json("GET", "/api/intel", nil, 403)
	v.json("PUT", "/api/intel/settings", map[string]any{"kev": false}, 403)
	if d, err := srv.Store.Get(ctx, model.CollIntel, "settings"); err != nil || d.Data["nvdApiKey"] != "secret-nvd-key" {
		t.Fatal("the key is stored (in the encrypted database)")
	}
}
