package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func newTenantServer(t *testing.T, tenant string) (*httptest.Server, *Server) {
	t.Helper()
	cfg := config.Config{PublicURL: "https://" + tenant + ".example.test", SessionTTL: time.Hour, SessionIdle: time.Hour,
		StoreEngine: "memory", TLSMode: config.TLSSelfSigned, TenantID: tenant}
	srv := New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv
}

func tenantGet(t *testing.T, ts *httptest.Server, token, tenantHdr, path string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if tenantHdr != "" {
		req.Header.Set(TenantHeader, tenantHdr)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// Two customers' instances: what one issues is refused by the other.
func TestTenantIsolation(t *testing.T) {
	tsA, _ := newTenantServer(t, "acme-health")
	tsB, _ := newTenantServer(t, "pet-shops")
	adminA, adminB := setupAdmin(t, tsA), setupAdmin(t, tsB)

	health := adminA.json("GET", "/api/health", nil, 200)
	if health["tenant"] != "acme-health" {
		t.Fatalf("health: %v", health)
	}

	me := adminA.json("GET", "/api/auth/me", nil, 200)
	tok := adminA.json("POST", "/api/tokens", map[string]any{"name": "reader", "ownerId": me["id"], "scopes": []string{"inventory:read"}, "expiresDays": 1}, 201)
	raw := tok["token"].(string)
	if !strings.HasPrefix(raw, "tc_acme-health.") {
		t.Fatalf("token %q does not name its tenant", raw)
	}

	if r := tenantGet(t, tsA, raw, "", "/api/fs/application"); r.StatusCode != 200 || r.Header.Get(TenantHeader) != "acme-health" {
		t.Fatalf("own instance: %d %q", r.StatusCode, r.Header.Get(TenantHeader))
	}
	if r := tenantGet(t, tsB, raw, "", "/api/fs/application"); r.StatusCode != 401 {
		t.Fatalf("another tenant's token: want 401, got %d", r.StatusCode)
	}
	// Even if B's database somehow held the same hash, the prefix is refused first.
	meB := adminB.json("GET", "/api/auth/me", nil, 200)
	tokB := adminB.json("POST", "/api/tokens", map[string]any{"name": "reader", "ownerId": meB["id"], "scopes": []string{"inventory:read"}, "expiresDays": 1}, 201)
	forged := "tc_acme-health." + strings.SplitN(tokB["token"].(string), ".", 2)[1]
	if r := tenantGet(t, tsB, forged, "", "/api/fs/application"); r.StatusCode != 401 {
		t.Fatalf("a token renamed to another tenant: want 401, got %d", r.StatusCode)
	}

	// A request meant for another tenant is refused before authentication.
	if r := tenantGet(t, tsB, "", "acme-health", "/api/health"); r.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("misdirected: want 421, got %d", r.StatusCode)
	}
	if r := tenantGet(t, tsA, "", "acme-health", "/api/health"); r.StatusCode != 200 {
		t.Fatalf("right tenant named: %d", r.StatusCode)
	}

	// The MCP server refuses another tenant's token too.
	req, _ := http.NewRequest("POST", tsB.URL+"/api/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+raw)
	req.Header.Set("Content-Type", "application/json")
	resp, err := tsB.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("MCP with another tenant's token: want 401, got %d", resp.StatusCode)
	}
}

// A single organisation's install behaves as before: no header, plain tokens.
func TestNoTenant(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	me := admin.json("GET", "/api/auth/me", nil, 200)
	tok := admin.json("POST", "/api/tokens", map[string]any{"name": "reader", "ownerId": me["id"], "scopes": []string{"inventory:read"}, "expiresDays": 1}, 201)
	raw := tok["token"].(string)
	if strings.Contains(raw, ".") {
		t.Fatalf("token %q", raw)
	}
	r := tenantGet(t, ts, raw, "", "/api/fs/application")
	if r.StatusCode != 200 || r.Header.Get(TenantHeader) != "" {
		t.Fatalf("%d %q", r.StatusCode, r.Header.Get(TenantHeader))
	}
	// A tenant-named token is refused by an install without tenants.
	if r := tenantGet(t, ts, "tc_someone."+strings.TrimPrefix(raw, "tc_"), "", "/api/fs/application"); r.StatusCode != 401 {
		t.Fatalf("want 401, got %d", r.StatusCode)
	}
}
