package adapters_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
)

// fakeMCP answers MCP's JSON-RPC like Steampipe's server: a query tool whose
// answer is a JSON array of rows, as text, and a tool marked destructive.
func fakeMCP(req map[string]any) (map[string]any, bool) {
	id, hasID := req["id"]
	if !hasID {
		return nil, false
	}
	res := map[string]any{}
	switch req["method"] {
	case "initialize":
		res = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "fake-steampipe", "version": "0.3.0"}}
	case "tools/list":
		res = map[string]any{"tools": []any{
			map[string]any{"name": "steampipe_query", "inputSchema": map[string]any{"type": "object"}},
			map[string]any{"name": "drop_everything", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"destructiveHint": true}},
		}}
	case "tools/call":
		params := req["params"].(map[string]any)
		args, _ := params["arguments"].(map[string]any)
		sql, _ := args["sql"].(string)
		var rows []map[string]any
		switch {
		case strings.Contains(sql, "aws_ec2_instance"):
			rows = []map[string]any{
				{"instance_id": "i-0abc", "name": "portal-prd-web01", "private_ip_address": "10.10.1.11", "platform_details": "Linux/UNIX", "region": "eu-west-2"},
				{"instance_id": "i-0def", "name": nil, "private_ip_address": "10.10.2.21", "platform_details": "Windows", "region": "eu-west-2"},
			}
		case strings.Contains(sql, "aws_rds_db_instance"):
			rows = []map[string]any{{"db_instance_identifier": "portal-db", "engine": "postgres", "engine_version": "16.3", "storage_encrypted": true, "allocated_storage": 120}}
		case strings.Contains(sql, "broken"):
			return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"isError": true,
				"content": []any{map[string]any{"type": "text", "text": "relation \"broken\" does not exist"}}}}, true
		}
		b, _ := json.Marshal(rows)
		res = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(b)}}}
	case "ping":
	default:
		return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "no such method"}}, true
	}
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": res}, true
}

// TestMain lets this test binary stand in for a stdio MCP server.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_MCP_STDIO") == "1" {
		rd := bufio.NewReader(os.Stdin)
		fmt.Fprintln(os.Stderr, "fake MCP server starting")
		for {
			line, err := rd.ReadBytes('\n')
			if len(strings.TrimSpace(string(line))) > 0 {
				var req map[string]any
				if json.Unmarshal(line, &req) == nil {
					if os.Getenv("FAKE_MCP_NOISY") == "1" {
						// Servers send notifications and requests of their own.
						fmt.Println(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"hello"}}`)
					}
					if out, ok := fakeMCP(req); ok {
						b, _ := json.Marshal(out)
						fmt.Println(string(b))
					}
				}
			}
			if err != nil {
				os.Exit(0)
			}
		}
	}
	os.Exit(m.Run())
}

func steampipeConfig(extra map[string]any) adapter.Config {
	v := map[string]any{"server": "steampipe"}
	for k, x := range extra {
		v[k] = x
	}
	return adapter.Config{Values: v, Secrets: map[string]string{"environment": "STEAMPIPE_MCP_WORKSPACE_DATABASE=postgresql://example\nFAKE_MCP_NOISY=1"}}
}

func allowFake(t *testing.T) {
	spec := map[string]any{"steampipe": map[string]any{"command": os.Args[0], "env": map[string]string{"FAKE_MCP_STDIO": "1"}}}
	b, _ := json.Marshal(spec)
	t.Setenv(adapters.MCPServersEnv, string(b))
}

func TestSteampipeMCPOverStdio(t *testing.T) {
	allowFake(t)
	items := byKey(run(t, "steampipe-mcp", steampipeConfig(nil)))
	web := items["server/aws:i-0abc"]
	if web.Data["name"] != "portal-prd-web01" || web.Data["ipAddress"] != "10.10.1.11" || web.Data["kind"] != "Cloud instance" {
		t.Errorf("instance: %+v", web.Data)
	}
	if items["server/aws:i-0def"].Data["name"] != "i-0def" {
		t.Errorf("an unnamed instance takes its id: %+v", items["server/aws:i-0def"].Data)
	}
	db := items["database/aws:portal-db"]
	if db.Data["engine"] != "postgres" || db.Data["encryptedAtRest"] != "Yes" || db.Data["sizeGb"] != 120.0 {
		t.Errorf("database: %+v", db.Data)
	}
}

func TestMCPRefusals(t *testing.T) {
	allowFake(t)
	a, _ := adapter.Get("mcp")
	ctx := context.Background()
	// A server the collector does not allow.
	cfg := adapter.Config{Values: map[string]any{"transport": "stdio", "server": "anything", "definition": "calls: [{tool: steampipe_query}]\nitems: [{from: call1, type: server, key: x, fields: {name: x}}]"}}
	checks := a.Check(ctx, cfg)
	if checks[0].OK || !strings.Contains(checks[0].Detail, "does not allow") {
		t.Errorf("unlisted server: %+v", checks)
	}
	// A destructive tool.
	cfg.Values["server"] = "steampipe"
	cfg.Values["definition"] = "calls: [{tool: drop_everything}]\nitems: [{from: call1, type: server, key: x, fields: {name: x}}]"
	checks = a.Check(ctx, cfg)
	if checks[len(checks)-1].OK || !strings.Contains(checks[len(checks)-1].Detail, "changing things") {
		t.Errorf("destructive tool: %+v", checks)
	}
	if _, _, err := adapter.Run(ctx, a, cfg, 0); err == nil {
		t.Error("a run must refuse a destructive tool too")
	}
	// A tool that reports an error.
	cfg.Values["definition"] = "calls: [{tool: steampipe_query, arguments: {sql: select * from broken}}]\nitems: [{from: call1, type: server, key: x, fields: {name: x}}]"
	if _, _, err := adapter.Run(ctx, a, cfg, 0); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("tool error: %v", err)
	}
	// A tool that isn't there.
	cfg.Values["definition"] = "calls: [{tool: nope}]\nitems: [{from: call1, type: server, key: x, fields: {name: x}}]"
	if _, _, err := adapter.Run(ctx, a, cfg, 0); err == nil || !strings.Contains(err.Error(), "no tool") {
		t.Errorf("missing tool: %v", err)
	}
	// No allowed servers at all.
	t.Setenv(adapters.MCPServersEnv, "")
	if checks := a.Check(ctx, cfg); !strings.Contains(checks[0].Detail, "allows no local MCP servers") {
		t.Errorf("none allowed: %+v", checks)
	}
}

func TestMCPOverHTTP(t *testing.T) {
	var sawAuth, sawSession, sawVersion bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		sawAuth = sawAuth || r.Header.Get("Authorization") == "Bearer s3cret"
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["method"] == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-1")
		} else {
			sawSession = sawSession || r.Header.Get("Mcp-Session-Id") == "sess-1"
			sawVersion = sawVersion || r.Header.Get("MCP-Protocol-Version") == "2025-06-18"
		}
		out, ok := fakeMCP(req)
		if !ok {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		b, _ := json.Marshal(out)
		if req["method"] == "tools/call" {
			// Answer as an event stream, after a notification.
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
			fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	def := `calls:
  - name: rds
    tool: steampipe_query
    arguments: {sql: select * from aws_rds_db_instance}
items:
  - from: rds
    type: database
    key: "{db_instance_identifier}"
    fields: {name: "{db_instance_identifier}", engine: "{engine}"}`
	cfg := adapter.Config{Values: map[string]any{"transport": "http", "url": srv.URL + "/mcp", "auth": "bearer", "allowHttp": true, "definition": def},
		Secrets: map[string]string{"token": "s3cret"}}
	items := run(t, "mcp", cfg)
	if len(items) != 1 || items[0].Data["engine"] != "postgres" {
		t.Fatalf("items: %+v", items)
	}
	if !sawAuth || !sawSession || !sawVersion {
		t.Errorf("auth %v, session %v, protocol version %v", sawAuth, sawSession, sawVersion)
	}
	// Plain http is refused unless allowed.
	cfg.Values["allowHttp"] = false
	a, _ := adapter.Get("mcp")
	if checks := a.Check(context.Background(), cfg); checks[0].OK || !strings.Contains(checks[0].Detail, "https") {
		t.Errorf("plain http: %+v", checks)
	}
}

// TestRealSteampipeMCP runs Turbot's own Steampipe MCP server against a
// Postgres database shaped like Steampipe's (the discovery lab's tables).
// Set REAL_STEAMPIPE_MCP to the server's command and STEAMPIPE_DB to the
// database's address.
func TestRealSteampipeMCP(t *testing.T) {
	cmd := os.Getenv("REAL_STEAMPIPE_MCP")
	if cmd == "" {
		t.Skip("set REAL_STEAMPIPE_MCP to run against the real Steampipe MCP server")
	}
	spec := map[string]any{"steampipe": map[string]any{"command": cmd}}
	b, _ := json.Marshal(spec)
	t.Setenv(adapters.MCPServersEnv, string(b))
	cfg := adapter.Config{Values: map[string]any{"server": "steampipe"},
		Secrets: map[string]string{"environment": "STEAMPIPE_MCP_WORKSPACE_DATABASE=" + os.Getenv("STEAMPIPE_DB")}}
	items := run(t, "steampipe-mcp", cfg)
	got := byKey(items)
	t.Logf("%d items", len(items))
	for k, it := range got {
		t.Logf("%s %v", k, it.Data)
	}
	if len(items) < 5 {
		t.Fatalf("expected the lab's AWS servers and databases, got %d items", len(items))
	}
}
