package collector_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
	"github.com/charlesgibbons/taisclann/backend/internal/adaptertest"
	"github.com/charlesgibbons/taisclann/backend/internal/collector"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func sealFor(t *testing.T, h *adaptertest.Harness, collectorID, conn, field, value string) seal.Envelope {
	t.Helper()
	for _, x := range h.Call("GET", "/api/collectors", nil)["items"].([]any) {
		c := x.(map[string]any)
		if c["id"] == collectorID {
			pub, err := seal.DecodePublic(c["sealingKey"].(string))
			if err != nil {
				t.Fatal(err)
			}
			e, err := seal.Seal(pub, "conn:"+conn+"/"+field, value)
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
	}
	t.Fatal("collector not found")
	return seal.Envelope{}
}

func TestAgentEndToEnd(t *testing.T) {
	// A source API the agent reads with a bearer token.
	var mu sync.Mutex
	hits := 0
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer api-key-1" {
			http.Error(w, "no", 401)
			return
		}
		mu.Lock()
		hits++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{
			map[string]any{"id": "1", "hostname": "lon-prd-web-01", "patched": "02/12/2026"},
			map[string]any{"id": "2", "hostname": "lon-dev-web-01", "patched": "15/10/2026"},
			map[string]any{"id": "3", "hostname": "mystery-box"},
		}})
	}))
	defer api.Close()
	adapters.HTTPClient = api.Client()
	defer func() { adapters.HTTPClient = nil }()

	h := adaptertest.New(t)
	h.Server.TLSPin = tlsutil.PinOf(h.TS.Certificate())
	prd := h.Call("POST", "/api/fs/environment", map[string]any{"data": map[string]any{"name": "Production", "code": "prd"}})["id"].(string)
	h.Call("POST", "/api/fs/environment", map[string]any{"data": map[string]any{"name": "Development", "code": "dev"}})

	// An administrator adds a collector and gets a join code with the pin.
	created := h.Call("POST", "/api/collectors", map[string]any{"name": "london-dc", "zone": "London DC"})
	code := created["joinCode"].(string)
	collID := created["collector"].(map[string]any)["id"].(string)
	if parts := strings.Split(strings.TrimPrefix(code, "tcj_"), "."); len(parts) != 3 || parts[2] != h.Server.TLSPin {
		t.Fatalf("join code %q has no pin", code)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	// A wrong code is refused; so is a right code with the wrong pin.
	if _, err := collector.Join(ctx, h.TS.URL, "tcj_"+collID+".wrong."+h.Server.TLSPin, "", dir); err == nil {
		t.Fatal("wrong join code accepted")
	}
	parts := strings.Split(code, ".")
	if _, err := collector.Join(ctx, h.TS.URL, parts[0]+"."+parts[1]+".sha256-AAAA", "", dir); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("a mismatched pin must stop the join before the code is sent: %v", err)
	}
	id, err := collector.Join(ctx, h.TS.URL, code, "", dir)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "identity.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode %v", st.Mode().Perm())
	}
	if _, err := collector.Join(ctx, h.TS.URL, code, "", t.TempDir()); err == nil {
		t.Fatal("a join code worked twice")
	}

	agent, err := collector.NewAgent(id)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = agent.Run(ctx); close(done) }()
	status := func() string {
		for _, x := range h.Call("GET", "/api/collectors", nil)["items"].([]any) {
			if c := x.(map[string]any); c["id"] == collID {
				return c["status"].(string)
			}
		}
		return ""
	}
	waitFor(t, "the collector to come online", func() bool { return status() == "online" })

	def := "requests:\n  - {name: assets, path: /, items: data}\nitems:\n  - type: server\n    key: '{id}'\n    match: [name]\n    fields: {name: '{hostname}', lastPatched: '{patched|date}'}\n"
	config := map[string]any{"baseUrl": api.URL, "auth": "bearer", "definition": def}
	envRule := map[string]any{"mode": "rules", "useNaming": true, "rules": []any{}}
	token := sealFor(t, h, collID, "assets", "token", "api-key-1")

	// The wizard tests the connection on the collector, with a preview.
	test := h.Call("POST", "/api/connection-tests", map[string]any{"adapter": "rest", "connection": "assets", "managed": "agent",
		"collectorId": collID, "config": config, "secrets": map[string]any{"token": token}, "environmentRule": envRule})
	var res map[string]any
	waitFor(t, "the test result", func() bool {
		res = h.Call("GET", "/api/connection-tests/"+test["id"].(string), nil)
		return res["status"] == "done"
	})
	for _, c := range res["checks"].([]any) {
		if c.(map[string]any)["ok"] != true {
			t.Fatalf("check failed: %v", c)
		}
	}
	preview := map[string]map[string]any{}
	for _, x := range res["preview"].([]any) {
		m := x.(map[string]any)
		preview[m["name"].(string)] = m
	}
	if preview["lon-prd-web-01"]["environmentName"] != "Production" || preview["mystery-box"]["environmentUnknown"] != true {
		t.Fatalf("preview environments: %v", res["preview"])
	}

	// A secret sealed to another collector is refused.
	other, _ := seal.GenerateKey()
	wrong, _ := seal.Seal(other.PublicKey(), "conn:assets/token", "x")
	if code, _ := h.Do("POST", "/api/connections", map[string]any{"name": "assets", "adapter": "rest", "managed": "agent",
		"collectorId": collID, "config": config, "secrets": map[string]any{"token": wrong}}); code != 400 {
		t.Fatalf("wrongly sealed secret: %d", code)
	}

	// Save and run.
	h.Call("POST", "/api/connections", map[string]any{"name": "assets", "displayName": "Asset API", "adapter": "rest", "managed": "agent",
		"collectorId": collID, "config": config, "secrets": map[string]any{"token": token}, "schedule": "24h", "environmentRule": envRule, "run": true})
	waitFor(t, "the first run", func() bool {
		c := h.Call("GET", "/api/connections/assets", nil)
		// The run record gets its trigger when the agent reports the finish,
		// a moment after the collection itself is marked complete.
		runs, _ := c["runs"].([]any)
		return c["lastRunStatus"] == "ok" && len(runs) == 1 && runs[0].(map[string]any)["trigger"] != nil
	})
	pending := h.Records("pending", "assets")
	if len(pending) != 3 || pending["lon-prd-web-01"]["environmentName"] != "Production" || pending["mystery-box"]["environmentUnknown"] != true {
		t.Fatalf("pending: %v", pending)
	}
	if pending["lon-prd-web-01"]["data"].(map[string]any)["environment"] != prd {
		t.Fatal("the environment was not set on the server's data")
	}
	conn := h.Call("GET", "/api/connections/assets", nil)
	runs := conn["runs"].([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["trigger"] != "first" || conn["secretsSet"].([]any)[0] != "token" {
		t.Fatalf("connection view: %v", conn)
	}
	if strings.Contains(mustJSON(conn), "api-key-1") || strings.Contains(mustJSON(conn), token.CT) {
		t.Fatal("the connection view exposes the secret")
	}

	// Run now.
	h.Call("POST", "/api/connections/assets/run", map[string]any{})
	waitFor(t, "the second run", func() bool {
		return len(h.Call("GET", "/api/connections/assets", nil)["runs"].([]any)) == 2
	})

	// Another collector cannot send items for this connection.
	c2 := h.Call("POST", "/api/collectors", map[string]any{"name": "dublin"})
	id2, err := collector.Join(ctx, h.TS.URL, c2["joinCode"].(string), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := collector.NewAgent(id2)
	_, err = a2.Client().Send(ctx, "assets", "", "", []adapter.Item{{Type: "server", Key: "x", Data: map[string]any{"name": "x"}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("cross-collector ingest: %v", err)
	}

	// Disabling a collector cuts it off at once.
	h.Call("PUT", "/api/collectors/"+collID, map[string]any{"disabled": true})
	if _, err := agent.Client().Send(ctx, "assets", "", "", nil, nil); err == nil {
		t.Fatal("a disabled collector could still send")
	}
	cancel()
	<-done
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
