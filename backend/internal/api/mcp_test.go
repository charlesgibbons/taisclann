package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type mcpClient struct {
	t *testing.T
	b *bearer
	n int
}

func (m *mcpClient) call(method string, params any) (map[string]any, map[string]any) {
	m.t.Helper()
	m.n++
	code, res := m.b.do("POST", "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": m.n, "method": method, "params": params})
	if code != 200 {
		m.t.Fatalf("%s: %d %v", method, code, res)
	}
	r, _ := res["result"].(map[string]any)
	e, _ := res["error"].(map[string]any)
	return r, e
}

// tool calls a tool and returns its structured answer, or fails on an error.
func (m *mcpClient) tool(name string, args map[string]any) map[string]any {
	m.t.Helper()
	r, e := m.call("tools/call", map[string]any{"name": name, "arguments": args})
	if e != nil {
		m.t.Fatalf("%s: %v", name, e)
	}
	if r["isError"] == true {
		m.t.Fatalf("%s failed: %v", name, r["content"])
	}
	return r["structuredContent"].(map[string]any)
}

func (m *mcpClient) toolErr(name string, args map[string]any) string {
	m.t.Helper()
	r, _ := m.call("tools/call", map[string]any{"name": name, "arguments": args})
	if r["isError"] != true {
		m.t.Fatalf("%s should fail: %v", name, r)
	}
	return r["content"].([]any)[0].(map[string]any)["text"].(string)
}

func newMCP(t *testing.T, admin *client, base string, hc *http.Client, scopes []string) *mcpClient {
	me := admin.json("GET", "/api/auth/me", nil, 200)
	tok := admin.json("POST", "/api/tokens", map[string]any{"name": "Claude", "ownerId": me["id"], "scopes": scopes, "expiresDays": 30}, 201)
	return &mcpClient{t: t, b: &bearer{t: t, base: base, hc: hc, token: tok["token"].(string)}}
}

func TestMCPServer(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 200)
	hc := &http.Client{Transport: ts.Client().Transport}

	// No token, or a session: refused.
	noTok := &bearer{t: t, base: ts.URL, hc: hc}
	if code, _ := noTok.do("POST", "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); code != 401 {
		t.Fatalf("without a token: %d", code)
	}
	if code, _ := admin.do("POST", "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); code != 401 {
		t.Fatalf("a session is not a token: %d", code)
	}

	m := newMCP(t, admin, ts.URL, hc, []string{"inventory:read", "findings:read", "ingest:write"})
	init, _ := m.call("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"}})
	if init["protocolVersion"] != "2025-06-18" || init["serverInfo"].(map[string]any)["name"] != "taisclann" || init["instructions"] == "" {
		t.Fatalf("initialize: %v", init)
	}
	if code, _ := m.b.do("POST", "/api/mcp", map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); code != 202 {
		t.Errorf("a notification should get 202, got %d", code)
	}
	if code, _ := m.b.do("GET", "/api/mcp", nil); code != 405 {
		t.Errorf("GET should be 405, got %d", code)
	}
	tools, _ := m.call("tools/list", map[string]any{})
	names := map[string]bool{}
	for _, x := range tools["tools"].([]any) {
		tm := x.(map[string]any)
		names[tm["name"].(string)] = true
		if tm["inputSchema"] == nil || tm["annotations"] == nil {
			t.Errorf("tool %v lacks a schema or annotations", tm["name"])
		}
	}
	for _, n := range []string{"search", "explain", "impact", "depends_on", "findings", "who_owns", "organisation", "provenance", "propose"} {
		if !names[n] {
			t.Errorf("missing tool %s", n)
		}
	}
	if _, e := m.call("nonsense/method", nil); e == nil || e["code"] != float64(-32601) {
		t.Errorf("unknown method: %v", e)
	}

	// search
	res := m.tool("search", map[string]any{"query": "pacs"})
	hits := res["results"].([]any)
	if len(hits) < 3 || hits[0].(map[string]any)["name"] != "PACS" {
		t.Fatalf("search pacs: %v", hits)
	}

	// impact of the unsupported PACS database server: PACS, Diagnostics and the divisions.
	im := m.tool("impact", map[string]any{"type": "server", "name": "pacs-prd-db01"})
	if im["highestCriticality"] != "C1 Business critical" || im["specialCategoryData"] != true || im["stake"].(float64) < 8 {
		t.Errorf("impact summary: %v %v %v", im["highestCriticality"], im["specialCategoryData"], im["stake"])
	}
	b, _ := json.Marshal(im)
	for _, want := range []string{"PACS", "Diagnostics", "Clinical Support Services", "Radiology", "Example NHS Trust"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("impact of pacs-prd-db01 should reach %s", want)
		}
	}
	// A path reads from the server up to the trust.
	paths := im["paths"].([]any)
	if len(paths) == 0 {
		t.Fatal("no paths")
	}
	first := paths[0].([]any)
	if first[0].(map[string]any)["name"] != "pacs-prd-db01" || first[1].(map[string]any)["via"] != "runs" {
		t.Errorf("path starts: %v", first[:2])
	}

	// explain
	ex := m.tool("explain", map[string]any{"name": "Legacy PAS"})
	if ex["record"].(map[string]any)["name"] != "Legacy PAS" || len(ex["whyItExists"].([]any)) == 0 || len(ex["openFindings"].([]any)) == 0 {
		t.Errorf("explain Legacy PAS: %v", ex)
	}
	// An ambiguous name lists the choices.
	if msg := m.toolErr("explain", map[string]any{"name": "prd-app0"}); !strings.Contains(msg, "records match") {
		t.Errorf("ambiguous: %s", msg)
	}

	// depends_on: the EPR needs its servers and the integration engine.
	dep := m.tool("depends_on", map[string]any{"type": "application", "name": "Electronic Patient Record"})
	b, _ = json.Marshal(dep)
	for _, want := range []string{"epr-prd-app01", "Integration Engine", "core-fw01"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the EPR should need %s", want)
		}
	}

	// findings, ranked by stake: the top ones concern C1 systems.
	fs := m.tool("findings", map[string]any{"minSeverity": "medium", "limit": 10})
	top := fs["findings"].([]any)[0].(map[string]any)
	if top["stake"].(float64) < 8 {
		t.Errorf("top finding should have a high stake: %v", top)
	}
	// Only those reaching Pharmacy.
	ph := m.tool("findings", map[string]any{"organisation": "Pharmacy"})
	b, _ = json.Marshal(ph)
	if !strings.Contains(string(b), "pharmacy-db") || strings.Contains(string(b), "pacs-prd-db01") {
		t.Errorf("findings for Pharmacy: %s", b)
	}

	// who_owns and organisation
	own := m.tool("who_owns", map[string]any{"type": "application", "name": "PACS"})
	if own["owners"].(map[string]any)["informationAssetOwner"] != "Divisional Director, Clinical Support" || len(own["owningOrganisations"].([]any)) != 1 {
		t.Errorf("who owns PACS: %v", own)
	}
	org := m.tool("organisation", map[string]any{"name": "Clinical Support Services"})
	b, _ = json.Marshal(org)
	if !strings.Contains(string(b), "Laboratory Information System") || len(org["below"].([]any)) != 6 {
		t.Errorf("Clinical Support Services: below %v", org["below"])
	}

	// provenance: the pack set the fields.
	pv := m.tool("provenance", map[string]any{"type": "application", "name": "PACS"})
	if !strings.Contains(string(mustJSON(pv)), "pack") {
		t.Errorf("provenance: %v", pv)
	}

	// propose: to the review queue, never the register.
	pr := m.tool("propose", map[string]any{"type": "application", "name": "Sepsis Alerts", "reason": "Seen in the EPR's integration logs",
		"fields": map[string]any{"criticality": "C2 Important"}, "relations": []any{map[string]any{"type": "depends_on", "toType": "application", "toName": "Electronic Patient Record"}}})
	if pr["new"].(float64) < 1 {
		t.Fatalf("propose: %v", pr)
	}
	if found := m.tool("search", map[string]any{"query": "Sepsis"}); len(found["results"].([]any)) != 0 {
		t.Error("a proposal must not reach the register before review")
	}
	_, queue := admin.do("GET", "/api/discovery/items?source=mcp&status=pending", nil)
	if !strings.Contains(string(queue), "Sepsis Alerts") {
		t.Errorf("the proposal should be in the review queue: %v", queue)
	}

	// A read-only token sees no propose tool and cannot call it.
	ro := newMCP(t, admin, ts.URL, hc, []string{"inventory:read"})
	tl, _ := ro.call("tools/list", nil)
	for _, x := range tl["tools"].([]any) {
		if n := x.(map[string]any)["name"]; n == "propose" || n == "findings" {
			t.Errorf("a read-only token should not see %s", n)
		}
	}
	if msg := ro.toolErr("propose", map[string]any{"type": "application", "name": "X", "reason": "y"}); !strings.Contains(msg, "ingest:write") {
		t.Errorf("read-only propose: %s", msg)
	}

	// Another web site's page may not call it (DNS rebinding).
	req, _ := http.NewRequest("POST", ts.URL+"/api/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer "+m.b.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != 403 {
		t.Errorf("foreign origin: %v %v", err, resp.StatusCode)
	}

	// Every call is audited.
	audit := admin.json("GET", "/api/audit?limit=200", nil, 200)
	if !strings.Contains(string(mustJSON(audit)), "mcp_call") {
		t.Error("MCP calls should be in the audit log")
	}
}
