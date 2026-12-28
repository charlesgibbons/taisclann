package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestModulesOff(t *testing.T) {
	if err := CheckModulesOff([]string{"webhooks", "mcp", "deployments"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckModulesOff([]string{"nonsense"}); err == nil || !strings.Contains(err.Error(), "not a module") {
		t.Fatal(err)
	}
	// Turning off what another module needs is refused, naming both.
	if err := CheckModulesOff([]string{"discovery"}); err == nil || !strings.Contains(err.Error(), "needs discovery") {
		t.Fatal(err)
	}
	if err := CheckModulesOff([]string{"discovery", "connections", "collectors", "agents", "deployments"}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, StoreEngine: "memory",
		TLSMode: config.TLSSelfSigned, ModulesOff: []string{"webhooks", "mcp", "deployments", "packs"}}
	srv := New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	admin := setupAdmin(t, ts)
	conf := admin.json("GET", "/api/auth/config", nil, 200)
	if !strings.Contains(strings.Join(strSlice(conf["modulesOff"]), ","), "webhooks") {
		t.Fatal(conf)
	}
	for _, p := range []string{"/api/webhooks", "/api/deployments", "/api/packs"} {
		admin.json("GET", p, nil, 404)
	}
	admin.json("POST", "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, 404)
	// What stays on still works.
	admin.json("GET", "/api/collectors", nil, 200)
	admin.json("GET", "/api/fs/application", nil, 200)
	// Changes raise no webhook deliveries.
	admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Quiet"}}, 201)
	if n, _ := srv.Store.Collections(t.Context()); n["_webhook_delivery"] > 0 {
		t.Fatal("deliveries queued with webhooks off")
	}
}
