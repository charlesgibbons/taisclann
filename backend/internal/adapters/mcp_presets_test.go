package adapters_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// fakeTool is one tool of a fake MCP server: its schema and its answer.
type fakeTool struct {
	schema map[string]any
	answer func(args map[string]any) any
}

// mcpFake is a Streamable HTTP MCP server with the tools given, which also
// answers OAuth token requests at /token. It records each call's arguments.
type mcpFake struct {
	*httptest.Server
	mu    sync.Mutex
	calls []map[string]any
	auth  []string
}

func newMCPFake(t *testing.T, tools map[string]fakeTool) *mcpFake {
	f := &mcpFake{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" || r.URL.Path == "/oauth_token.do" {
			_ = r.ParseForm()
			if r.Form.Get("client_secret") == "wrong" {
				w.WriteHeader(401)
				w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"access_token":"tok-123","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		id, ok := req["id"]
		if !ok {
			w.WriteHeader(202)
			return
		}
		f.mu.Lock()
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.mu.Unlock()
		var res any
		switch req["method"] {
		case "initialize":
			res = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake", "version": "1"}}
		case "tools/list":
			var list []any
			for name, tl := range tools {
				list = append(list, map[string]any{"name": name, "inputSchema": tl.schema, "annotations": map[string]any{"readOnlyHint": true}})
			}
			res = map[string]any{"tools": list}
		case "tools/call":
			p := req["params"].(map[string]any)
			args, _ := p["arguments"].(map[string]any)
			f.mu.Lock()
			f.calls = append(f.calls, map[string]any{"tool": p["name"], "args": args})
			f.mu.Unlock()
			tl, ok := tools[p["name"].(string)]
			if !ok {
				res = map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": "no such tool"}}}
				break
			}
			out := tl.answer(args)
			if e, isErr := out.(error); isErr {
				res = map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": e.Error()}}}
				break
			}
			b, _ := json.Marshal(out)
			res = map[string]any{"content": []any{map[string]any{"type": "text", "text": string(b)}}}
		default:
			res = map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": res})
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *mcpFake) callsOf(tool string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, c := range f.calls {
		if c["tool"] == tool {
			out = append(out, c["args"].(map[string]any))
		}
	}
	return out
}

func schema(required []string, props ...string) map[string]any {
	p := map[string]any{}
	for _, n := range props {
		p[n] = map[string]any{"type": "string"}
	}
	r := make([]any, len(required))
	for i, x := range required {
		r[i] = x
	}
	return map[string]any{"type": "object", "properties": p, "required": r}
}

func TestGCPAssetMCP(t *testing.T) {
	// The server spells its arguments in camelCase; the preset's are snake_case.
	f := newMCPFake(t, map[string]fakeTool{
		"list_assets": {schema: schema([]string{"parent"}, "parent", "assetTypes", "contentType", "pageSize", "pageToken"),
			answer: func(a map[string]any) any {
				if a["parent"] != "organizations/42" || a["contentType"] != "RESOURCE" || a["pageSize"] != float64(500) {
					return fmt.Errorf("bad arguments %v", a)
				}
				if a["pageToken"] == nil {
					return map[string]any{"assets": []any{
						map[string]any{"name": "//compute.googleapis.com/projects/p/zones/europe-west2-a/instances/web-1", "assetType": "compute.googleapis.com/Instance",
							"resource": map[string]any{"location": "europe-west2-a", "data": map[string]any{"name": "web-1", "status": "RUNNING", "machineType": "e2-standard-4"}}},
					}, "nextPageToken": "p2"}
				}
				return map[string]any{"assets": []any{
					map[string]any{"name": "//sqladmin.googleapis.com/projects/p/instances/portal-db", "assetType": "sqladmin.googleapis.com/Instance",
						"resource": map[string]any{"data": map[string]any{"name": "portal-db", "databaseVersion": "POSTGRES_15"}}},
					map[string]any{"name": "//container.googleapis.com/projects/p/locations/europe-west2/clusters/gke-1", "assetType": "container.googleapis.com/Cluster",
						"resource": map[string]any{"location": "europe-west2", "data": map[string]any{"name": "gke-1", "currentMasterVersion": "1.31"}}},
				}}
			}},
	})
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyJSON, _ := json.Marshal(map[string]any{"client_email": "ro@p.iam.gserviceaccount.com", "token_uri": f.URL + "/token",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	items := byKey(run(t, "gcp-asset-mcp", adapter.Config{Values: map[string]any{"parent": "organizations/42", "url": f.URL + "/mcp", "allowHttp": true},
		Secrets: map[string]string{"serviceAccountKey": string(keyJSON)}}))
	vm := items["server/gcp://compute.googleapis.com/projects/p/zones/europe-west2-a/instances/web-1"]
	if vm.Data["name"] != "web-1" || vm.Data["cloudState"] != "RUNNING" || vm.Data["location"] != "europe-west2-a" {
		t.Fatalf("vm %+v (all %v)", vm, keysOf(items))
	}
	if items["database/gcp://sqladmin.googleapis.com/projects/p/instances/portal-db"].Data["engine"] != "POSTGRES_15" {
		t.Fatal("sql")
	}
	if items["cluster/gcp://container.googleapis.com/projects/p/locations/europe-west2/clusters/gke-1"].Data["version"] != "1.31" {
		t.Fatal("gke")
	}
	if f.auth[len(f.auth)-1] != "Bearer tok-123" {
		t.Fatal("no Google token sent", f.auth)
	}
	// A bad scope is refused before anything is called.
	a, _ := adapter.Get("gcp-asset-mcp")
	if c := a.Check(t.Context(), adapter.Config{Values: map[string]any{"parent": "everything"}}); c[0].OK {
		t.Fatal(c)
	}
}

func TestServiceNowMCP(t *testing.T) {
	services := []any{}
	for i := 0; i < 5; i++ {
		services = append(services, map[string]any{"name": fmt.Sprintf("Service %d", i), "sys_id": fmt.Sprintf("s%d", i), "service_type": "Application service"})
	}
	f := newMCPFake(t, map[string]fakeTool{
		"get_all_application_service_names": {schema: schema(nil, "include_inactive", "limit", "offset"),
			answer: func(a map[string]any) any {
				off := int(a["offset"].(float64))
				end := min(off+3, len(services)) // pages of 3, whatever was asked
				return map[string]any{"services": services[off:end], "has_more": end < len(services), "next_offset": end}
			}},
		// Its one argument's name is not known to the preset.
		"get_application_service_topology": {schema: schema([]string{"service_identifier"}, "service_identifier"),
			answer: func(a map[string]any) any {
				id := a["service_identifier"].(string)
				return map[string]any{"members": []any{
					map[string]any{"ci_name": "srv-" + id, "ci_class": "cmdb_ci_linux_server", "relationship": "Runs on::Runs", "direction": "downstream"},
					map[string]any{"ci_name": "shared-db01", "ci_class": "cmdb_ci_win_server", "relationship": "Depends on::Used by", "direction": "downstream"},
					map[string]any{"ci_name": "lb-1", "ci_class": "cmdb_ci_lb", "relationship": "Depends on::Used by", "direction": "upstream"},
				}}
			}},
	})
	items := run(t, "servicenow-mcp", adapter.Config{Values: map[string]any{"url": f.URL + "/mcp", "instance": f.URL, "clientId": "taisclann", "allowHttp": true},
		Secrets: map[string]string{"clientSecret": "s3cret"}})
	by := byKey(items)
	seen := map[any]bool{}
	for _, a := range f.callsOf("get_application_service_topology") {
		seen[a["service_identifier"]] = true
	}
	if len(seen) != 5 {
		t.Fatalf("topology read for %d services, over pages of 3", len(seen))
	}
	app := by["application/sn:s2"]
	if app.Data["name"] != "Service 2" || len(app.Relations) != 2 {
		t.Fatalf("application %+v", app)
	}
	// The shared server appears once, used by every service.
	n := 0
	for _, it := range items {
		if it.Type == "server" && it.Data["name"] == "shared-db01" {
			n++
		}
	}
	if n != 1 || by["server/sn:ci:lb-1"].Key != "" {
		t.Fatalf("servers: shared %d, %v", n, keysOf(by))
	}
	if f.auth[len(f.auth)-1] != "Bearer tok-123" {
		t.Fatal("no OAuth token sent")
	}
	// A wrong secret is reported as a sign-in failure.
	a, _ := adapter.Get("servicenow-mcp")
	c := a.Check(t.Context(), adapter.Config{Values: map[string]any{"url": f.URL + "/mcp", "instance": f.URL, "clientId": "x", "allowHttp": true},
		Secrets: map[string]string{"clientSecret": "wrong"}})
	if c[0].OK || !strings.Contains(c[0].Detail, "signing in") {
		t.Fatal(c)
	}
}

func TestNetBoxMCP(t *testing.T) {
	devices := []any{
		map[string]any{"id": 1, "name": "core-sw-01", "role": map[string]any{"name": "Core switch"}, "device_type": map[string]any{"model": "C9500", "manufacturer": map[string]any{"name": "Cisco"}},
			"primary_ip": map[string]any{"address": "10.0.0.2/24"}, "site": map[string]any{"name": "St Thomas'"}},
	}
	for i := 2; i <= 150; i++ {
		devices = append(devices, map[string]any{"id": i, "name": fmt.Sprintf("rack-srv-%03d", i), "role": map[string]any{"name": "Server"}, "serial": fmt.Sprintf("SN%d", i),
			"platform": map[string]any{"name": "Ubuntu 24.04"}, "site": map[string]any{"name": "Guy's"}})
	}
	f := newMCPFake(t, map[string]fakeTool{
		"netbox_get_objects": {schema: schema([]string{"object_type", "filters"}, "object_type", "filters", "fields", "limit", "offset"),
			answer: func(a map[string]any) any {
				off, lim := int(a["offset"].(float64)), int(a["limit"].(float64))
				var all []any
				switch a["object_type"] {
				case "dcim.device":
					all = devices
				case "virtualization.virtualmachine":
					all = []any{map[string]any{"id": 7, "name": "epr-app-01", "vcpus": 8, "memory": 32, "cluster": map[string]any{"name": "VMware Guy's"}}}
				}
				end := min(off+lim, len(all))
				if off > len(all) {
					off = len(all)
				}
				return map[string]any{"count": len(all), "next": nil, "previous": nil, "results": all[off:end]}
			}},
	})
	items := run(t, "netbox-mcp", adapter.Config{Values: map[string]any{"url": f.URL + "/mcp", "allowHttp": true}, Secrets: map[string]string{"token": "nbmcp"}})
	by := byKey(items)
	if sw := by["network_device/netbox:device:1"]; sw.Data["make"] != "Cisco" || sw.Data["location"] != "St Thomas'" {
		t.Fatalf("switch %+v", sw)
	}
	if by["server/netbox:device:1"].Key != "" {
		t.Fatal("the switch is also a server")
	}
	servers := 0
	for _, it := range items {
		if it.Type == "server" && strings.HasPrefix(it.Key, "netbox:device:") {
			servers++
		}
	}
	if servers != 149 {
		t.Fatalf("%d servers over two pages", servers)
	}
	if vm := by["server/netbox:vm:7"]; vm.Data["kind"] != "Virtual machine" || vm.Data["location"] != "VMware Guy's" {
		t.Fatalf("vm %+v", vm)
	}
	if f.auth[len(f.auth)-1] != "Bearer nbmcp" {
		t.Fatal("token not sent")
	}
}

func TestCloudQueryMCP(t *testing.T) {
	f := newMCPFake(t, map[string]fakeTool{
		// The query argument's name is the tool's own.
		"execute-postgres-query": {schema: schema([]string{"sql_query"}, "sql_query"),
			answer: func(a map[string]any) any {
				q := a["sql_query"].(string)
				switch {
				case strings.Contains(q, "aws_ec2_instances"):
					return []any{map[string]any{"instance_id": "i-1", "name": "web", "arn": "arn:aws:ec2:eu-west-2:1:instance/i-1", "region": "eu-west-2", "state": "running"}}
				case strings.Contains(q, "azure_compute_virtual_machines"):
					return []any{map[string]any{"id": "/subscriptions/x/VM1", "name": "vm1", "location": "uksouth"}}
				}
				return fmt.Errorf("relation does not exist") // RDS and GCP not synced
			}},
	})
	items := byKey(run(t, "cloudquery-mcp", adapter.Config{Values: map[string]any{"transport": "http", "url": f.URL + "/mcp", "allowHttp": true}}))
	if items["server/aws:arn:aws:ec2:eu-west-2:1:instance/i-1"].Data["cloudState"] != "running" || items["server/azure:/subscriptions/x/vm1"].Data["name"] != "vm1" {
		t.Fatalf("%v", keysOf(items))
	}
	// Tables that were skipped mean the run is not complete.
	a, _ := adapter.Get("cloudquery-mcp")
	_, res, err := adapter.Run(t.Context(), a, adapter.Config{Values: map[string]any{"transport": "http", "url": f.URL + "/mcp", "allowHttp": true}}, 0)
	if err != nil || len(res.Types) != 0 {
		t.Fatalf("complete types %v, %v", res.Types, err)
	}
}

func keysOf(m map[string]adapter.Item) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
