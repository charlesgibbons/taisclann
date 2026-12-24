package adapters_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	_ "github.com/lib/pq"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
	"github.com/charlesgibbons/taisclann/backend/internal/adaptertest"
	"github.com/charlesgibbons/taisclann/backend/internal/collector"
)

func checksOK(t *testing.T, checks []adapter.Check) {
	t.Helper()
	if len(checks) == 0 {
		t.Fatal("no checks")
	}
	for _, c := range checks {
		if !c.OK {
			t.Fatalf("check %q failed: %s", c.Name, c.Detail)
		}
	}
}

func TestManifestsAreComplete(t *testing.T) {
	names := map[string]bool{}
	for _, m := range adapter.Manifests() {
		names[m.Name] = true
		if m.Title == "" || m.Description == "" || m.Version == "" || len(m.Fields) == 0 || m.Runs == "" {
			t.Errorf("%s: incomplete manifest", m.Name)
		}
		for _, f := range m.Fields {
			if f.Key == "" || f.Label == "" || f.Type == "" {
				t.Errorf("%s: field %+v incomplete", m.Name, f)
			}
		}
	}
	for _, want := range []string{"entra", "cartography", "file", "rest", "steampipe"} {
		if !names[want] {
			t.Errorf("adapter %s not registered", want)
		}
	}
}

// File adapter, reading a folder as a collector would.

func TestFileAdapter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apps.csv")
	write := func(rows ...string) {
		body := "App ID;Application;Supplier;Last patched date;Users\n" + strings.Join(rows, "\n") + "\n"
		if err := os.WriteFile(path, []byte("\xef\xbb\xbf"+body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	conn := collector.Connection{Name: "apps-register", DisplayName: "Applications register", Adapter: "file", Config: adapter.Config{Values: map[string]any{
		"source": "folder", "path": filepath.Join(dir, "*.csv"), "type": "application", "keyColumn": "App ID", "nameColumn": "Application", "matchColumns": "App ID",
	}}}
	a, _ := adapter.Get("file")
	write("A1;Payroll;Acme Ltd;05/11/2026;120", "A2;Old Rota;Rota Co;01/01/2024;3")
	checksOK(t, a.Check(context.Background(), conn.Config))
	items, res, err := collector.Collect(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Data["lastPatchedDate"] != "2026-11-05" || items[0].Data["supplier"] != "Acme Ltd" || res.Types[0] != "application" {
		t.Fatalf("items = %+v types = %v", items, res.Types)
	}

	h := adaptertest.New(t)
	h.Lifecycle(adaptertest.Scenario{Conn: conn, ChangedItem: "Payroll", ChangedField: "supplier", RemovedItem: "Old Rota",
		Set: func(stage string) {
			switch stage {
			case "base":
				write("A1;Payroll;Acme Ltd;05/11/2026;120", "A2;Old Rota;Rota Co;01/01/2024;3")
			case "changed":
				write("A1;Payroll;Acme Group;05/11/2026;120", "A2;Old Rota;Rota Co;01/01/2024;3")
			case "removed":
				write("A1;Payroll;Acme Group;05/11/2026;120")
			}
		}})

	// Uploaded JSON with an advanced mapping.
	up := adapter.Config{Values: map[string]any{"source": "upload", "fileName": "x.json", "itemsPath": "data.apps",
		"content": `{"data": {"apps": [{"id": 1, "n": "CRM", "depts": ["Sales", "Marketing"]}]}}`,
		"mapping": "items:\n  - type: application\n    key: '{id}'\n    fields: {name: '{n}'}\n    relations:\n      - {type: used_by, toType: organisation, toKey: '{depts}'}\n"}}
	got, _, err := adapter.Run(context.Background(), a, up, 0)
	if err != nil || len(got) != 1 || len(got[0].Relations) != 2 {
		t.Fatalf("upload: %+v %v", got, err)
	}
	// A wrong name column is reported, not guessed.
	bad := adapter.Config{Values: map[string]any{"source": "upload", "content": "x,y\n1,2\n", "type": "application"}}
	if _, _, err := adapter.Run(context.Background(), a, bad, 0); err == nil || !strings.Contains(err.Error(), "name column") {
		t.Fatalf("expected a name column error, got %v", err)
	}
}

// REST adapter, against a fake API with paging and a bearer token.

type fakeAPI struct {
	mu     sync.Mutex
	assets []map[string]any
}

func (f *fakeAPI) set(assets ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assets = assets
}

func TestRESTAdapter(t *testing.T) {
	api := &fakeAPI{}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer api-key-1" {
			http.Error(w, `{"error":"no"}`, 401)
			return
		}
		api.mu.Lock()
		defer api.mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/assets":
			off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			end := min(off+2, len(api.assets))
			page := []map[string]any{}
			if off < len(api.assets) {
				page = api.assets[off:end]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": page})
		case "/api/v1/hosts":
			// next-url paging, the second page on a relative URL
			if r.URL.Query().Get("page") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"id": "h1", "name": "esx-01"}}, "next": "/api/v1/hosts?page=2"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"id": "h2", "name": "esx-02"}}, "next": ""})
		case "/api/v1/evil":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"id": "x", "name": "x"}}, "next": "https://elsewhere.example/steal"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	adapters.HTTPClient = srv.Client()
	defer func() { adapters.HTTPClient = nil }()

	def := `requests:
  - name: assets
    path: /api/v1/assets
    query: {limit: 2}
    items: data
    paginate: {type: offset, param: offset, size: 2}
  - name: hosts
    path: /api/v1/hosts
    items: items
    paginate: {type: next-url, path: next}
items:
  - from: assets
    type: server
    key: "{id}"
    match: [serialNumber, name]
    fields:
      name: "{hostname|lower}"
      os: "{os.name}"
      serialNumber: "{serial}"
      lastPatched: "{patched|date}"
    relations:
      - {type: runs_on, toType: server, toKey: "{host}"}
  - from: hosts
    type: server
    key: "{id}"
    fields: {name: "{name}", kind: Physical}
`
	conn := collector.Connection{Name: "lansweeper", DisplayName: "Lansweeper", Adapter: "rest", Config: adapter.Config{
		Values:  map[string]any{"baseUrl": srv.URL, "auth": "bearer", "definition": def},
		Secrets: map[string]string{"token": "api-key-1"}}}
	base := []map[string]any{
		{"id": "a1", "hostname": "WEB-01", "os": map[string]any{"name": "Ubuntu"}, "serial": "S1", "patched": "2026-12-01", "host": "h1"},
		{"id": "a2", "hostname": "WEB-02", "os": map[string]any{"name": "Ubuntu"}, "serial": "S2", "patched": "2026-11-20", "host": "h1"},
		{"id": "a3", "hostname": "DB-01", "os": map[string]any{"name": "RHEL"}, "serial": "S3", "patched": "2026-10-02", "host": "h2"},
	}
	api.set(base...)
	a, _ := adapter.Get("rest")
	checksOK(t, a.Check(context.Background(), conn.Config))
	items, _, err := collector.Collect(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 5 {
		t.Fatalf("want 3 assets (2 pages) + 2 hosts, got %d", len(items))
	}

	// Wrong key: a clear refusal.
	badConn := conn
	badConn.Config = adapter.Config{Values: conn.Config.Values, Secrets: map[string]string{"token": "wrong"}}
	if _, _, err := collector.Collect(context.Background(), badConn); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	// Paging may not leave the API's host.
	evil := adapter.Config{Values: map[string]any{"baseUrl": srv.URL, "auth": "bearer", "definition": "requests:\n  - {name: e, path: /api/v1/evil, items: items, paginate: {type: next-url, path: next}}\nitems:\n  - {type: server, key: '{id}', fields: {name: '{name}'}}\n"},
		Secrets: map[string]string{"token": "api-key-1"}}
	if _, _, err := adapter.Run(context.Background(), a, evil, 0); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("expected the off-host link to be refused, got %v", err)
	}
	// Plain http is refused unless allowed.
	plain := adapter.Config{Values: map[string]any{"baseUrl": "http://example.org", "definition": def}}
	if _, _, err := adapter.Run(context.Background(), a, plain, 0); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected http to be refused, got %v", err)
	}

	h := adaptertest.New(t)
	h.Lifecycle(adaptertest.Scenario{Conn: conn, ChangedItem: "web-01", ChangedField: "os", RemovedItem: "db-01",
		Set: func(stage string) {
			switch stage {
			case "base":
				api.set(base...)
			case "changed":
				b := append([]map[string]any{}, base...)
				b[0] = map[string]any{"id": "a1", "hostname": "WEB-01", "os": map[string]any{"name": "Ubuntu 24.04"}, "serial": "S1", "host": "h1"}
				api.set(b...)
			case "removed":
				api.set(base[0], base[1])
			}
		}})
	// Relations between discovered servers were created once both ends were approved.
	g := h.Call("GET", "/api/graph", nil)
	if n := len(g["edges"].([]any)); n < 2 {
		t.Fatalf("runs_on relations: %d", n)
	}
}

// Entra ID, against a fake Microsoft Graph.

func TestEntraAdapter(t *testing.T) {
	const tenant = "aaaaaaaa-0000-0000-0000-000000000001"
	var g *httptest.Server
	g = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/"+tenant+"/oauth2/v2.0/token":
			_ = r.ParseForm()
			if r.PostForm.Get("client_secret") != "secret" {
				http.Error(w, `{"error":"invalid_client"}`, 401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "graph-token", "token_type": "Bearer"})
			return
		case r.Header.Get("Authorization") != "Bearer graph-token":
			http.Error(w, "unauthorised", 401)
			return
		case r.URL.Path == "/v1.0/servicePrincipals":
			if r.URL.Query().Get("page") == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"value": []any{
						map[string]any{"id": "sp1", "appId": "app-salesforce", "displayName": "Salesforce", "appOwnerOrganizationId": "other-tenant",
							"servicePrincipalType": "Application", "tags": []string{"WindowsAzureActiveDirectoryIntegratedApp"},
							"homepage": "https://login.salesforce.com", "preferredSingleSignOnMode": "saml", "verifiedPublisher": map[string]any{"displayName": "Salesforce, Inc."}},
						map[string]any{"id": "sp2", "appId": "app-internal", "displayName": "Rota Planner", "appOwnerOrganizationId": tenant,
							"servicePrincipalType": "Application", "tags": []string{}},
						map[string]any{"id": "sp3", "appId": "app-teams", "displayName": "Microsoft Teams", "appOwnerOrganizationId": "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
							"servicePrincipalType": "Application", "tags": []string{"WindowsAzureActiveDirectoryIntegratedApp"}},
					},
					"@odata.nextLink": g.URL + "/v1.0/servicePrincipals?page=2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"id": "sp4", "appId": "app-hidden", "displayName": "Hidden", "appOwnerOrganizationId": "x", "servicePrincipalType": "Application"},
			}})
		case r.URL.Path == "/v1.0/users":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"id": "u1", "department": "Finance"}, map[string]any{"id": "u2", "department": "Finance"},
				map[string]any{"id": "u3", "department": "Finance"}, map[string]any{"id": "u4", "department": "Estates"},
			}})
		case r.URL.Path == "/v1.0/auditLogs/signIns":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{
				map[string]any{"appId": "app-salesforce", "userId": "u1", "createdDateTime": "2026-12-20T09:00:00Z"},
				map[string]any{"appId": "app-salesforce", "userId": "u2", "createdDateTime": "2026-12-21T09:00:00Z"},
				map[string]any{"appId": "app-salesforce", "userId": "u3", "createdDateTime": "2026-12-19T09:00:00Z"},
				map[string]any{"appId": "app-salesforce", "userId": "u4", "createdDateTime": "2026-12-18T09:00:00Z"},
				map[string]any{"appId": "app-teams", "userId": "u1", "createdDateTime": "2026-12-21T09:00:00Z"},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer g.Close()
	adapters.HTTPClient = g.Client()
	defer func() { adapters.HTTPClient = nil }()

	cfg := adapter.Config{Values: map[string]any{"tenantId": tenant, "clientId": "cid", "authorityUrl": g.URL, "graphUrl": g.URL},
		Secrets: map[string]string{"clientSecret": "secret"}}
	a, _ := adapter.Get("entra")
	checksOK(t, a.Check(context.Background(), cfg))
	bad := adapter.Config{Values: cfg.Values, Secrets: map[string]string{"clientSecret": "wrong"}}
	if c := a.Check(context.Background(), bad); c[0].OK {
		t.Fatal("wrong secret passed the sign-in check")
	}
	conn := collector.Connection{Name: "entra", DisplayName: "Microsoft Entra ID", Adapter: "entra", Config: cfg}
	items, _, err := collector.Collect(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]adapter.Item{}
	for _, it := range items {
		got[it.Data["name"].(string)] = it
	}
	sf := got["Salesforce"]
	if len(items) != 3 || sf.Type != "saas" || got["Rota Planner"].Type != "application" || got["Finance"].Type != "organisation" {
		t.Fatalf("items: %+v", items)
	}
	if sf.Data["activeUsers"] != 4.0 || sf.Data["lastUsed"] != "2026-12-21" || len(sf.Relations) != 1 {
		t.Fatalf("salesforce usage: %+v", sf)
	}
	if d, _ := sf.Data["departmentUsers"].(map[string]any); d["Finance"] != 3.0 {
		t.Fatalf("department users: %+v", sf.Data["departmentUsers"])
	}

	h := adaptertest.New(t)
	h.Run(conn)
	pending := h.Records("pending", "entra")
	sfRec := pending["Salesforce"]
	// The profile of the item under review shows usage and departments.
	prof := h.Call("GET", "/api/discovery/items/"+sfRec["id"].(string)+"/profile", nil)
	usage := prof["usage"].(map[string]any)
	if usage["activeUsers"] != 4.0 || usage["lastUsed"] != "2026-12-21" || len(usage["history"].([]any)) != 1 {
		t.Fatalf("usage: %+v", usage)
	}
	depts := prof["departments"].([]any)
	if len(depts) != 1 || depts[0].(map[string]any)["name"] != "Finance" || depts[0].(map[string]any)["users"] != 3.0 || depts[0].(map[string]any)["pending"] != true {
		t.Fatalf("departments: %+v", depts)
	}
	h.ApproveAll("entra")
	// After approval, the fact sheet's profile shows the same, linked.
	fsID := h.Records("approved", "entra")["Salesforce"]["factSheetId"].(string)
	fprof := h.Call("GET", "/api/fs/saas/"+fsID+"/profile", nil)
	fd := fprof["departments"].([]any)
	if len(fd) != 1 || fd[0].(map[string]any)["users"] != 3.0 || fd[0].(map[string]any)["id"] == "" {
		t.Fatalf("fact sheet departments: %+v", fd)
	}
	if len(fprof["sources"].([]any)) != 1 {
		t.Fatalf("sources: %+v", fprof["sources"])
	}
}

// Cartography, against a fake Neo4j.

func TestCartographyAdapter(t *testing.T) {
	var mu sync.Mutex
	instanceType, keepSecond := "t3.large", true
	neo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/db/neo4j/tx/commit" || r.Header.Get("Access-Mode") != "READ" {
			http.Error(w, "bad request", 400)
			return
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "neo4j" || p != "pw" {
			http.Error(w, "unauthorised", 401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var req struct {
			Statements []struct{ Statement string } `json:"statements"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		q := req.Statements[0].Statement
		res := func(cols []string, rows ...[]any) {
			data := []map[string]any{}
			for _, r := range rows {
				data = append(data, map[string]any{"row": r})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"columns": cols, "data": data}}, "errors": []any{}})
		}
		switch {
		case strings.Contains(q, "RETURN 1 AS ok"):
			res([]string{"ok"}, []any{1})
		case strings.Contains(q, "count(a)"):
			res([]string{"n"}, []any{1})
		case strings.Contains(q, "MATCH (a:AWSAccount) WHERE"):
			res([]string{"id", "name"}, []any{"111122223333", "Production"})
		case strings.Contains(q, "AWSDNSRecord"):
			res([]string{"id", "name", "type", "value", "instance", "account"},
				[]any{"Z1/web.example.org/A", "web.example.org.", "A", "10.0.1.5", "i-0abc", "111122223333"})
		case strings.Contains(q, "AWSEC2Instance"):
			rows := [][]any{{"i-0abc", "i-0abc", "web-prd-01", "10.0.1.5", nil, nil, "running", instanceType, nil, "eu-west-2", "111122223333"}}
			if keepSecond {
				rows = append(rows, []any{"i-0def", "i-0def", nil, "10.0.1.6", nil, nil, "running", "t3.small", "windows", "eu-west-2", "111122223333"})
			}
			res([]string{"id", "instanceid", "tagname", "privateip", "publicip", "publicdns", "state", "instancetype", "platform", "region", "account"}, rows...)
		default:
			res([]string{"id"})
		}
	}))
	defer neo.Close()
	adapters.HTTPClient = neo.Client()
	defer func() { adapters.HTTPClient = nil }()
	cfg := adapter.Config{Values: map[string]any{"neo4jUrl": neo.URL, "providers": []any{"aws"}}, Secrets: map[string]string{"password": "pw"}}
	a, _ := adapter.Get("cartography")
	checksOK(t, a.Check(context.Background(), cfg))
	conn := collector.Connection{Name: "cartography", DisplayName: "Cartography", Adapter: "cartography", Config: cfg}
	h := adaptertest.New(t)
	h.Lifecycle(adaptertest.Scenario{Conn: conn, ChangedItem: "web-prd-01", ChangedField: "instanceType", RemovedItem: "i-0def",
		Set: func(stage string) {
			mu.Lock()
			defer mu.Unlock()
			switch stage {
			case "base":
				instanceType, keepSecond = "t3.large", true
			case "changed":
				instanceType = "t3.xlarge"
			case "removed":
				keepSecond = false
			}
		}})
	g := h.Call("GET", "/api/graph", nil)
	// 2 servers hosted in the account, and the DNS record resolving to its server
	if n := len(g["edges"].([]any)); n != 3 {
		t.Fatalf("relations: %d, want 3", n)
	}
}

// Steampipe, against a real Postgres standing in for Steampipe's endpoint.
// Set TAISCLANN_TEST_POSTGRES=host:port:user:password to run it.

func TestSteampipeAdapter(t *testing.T) {
	spec := os.Getenv("TAISCLANN_TEST_POSTGRES")
	if spec == "" {
		t.Skip("set TAISCLANN_TEST_POSTGRES=host:port:user:password to test against Postgres")
	}
	p := strings.SplitN(spec, ":", 4)
	db, err := sql.Open("postgres", fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=postgres sslmode=disable", p[0], p[1], p[2], p[3]))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`drop table if exists aws_ec2_instance`,
		`create table aws_ec2_instance (instance_id text, instance_type text, instance_state text, private_ip_address inet,
		   public_ip_address inet, platform_details text, launch_time timestamptz, account_id text, region text, arn text, tags jsonb)`,
		`insert into aws_ec2_instance values
		   ('i-1', 't3.large', 'running', '10.0.0.1', null, 'Linux/UNIX', '2026-11-01T10:00:00Z', '111122223333', 'eu-west-2', 'arn:1', '{"Name":"web-prd-01"}'),
		   ('i-2', 't3.small', 'running', '10.0.0.2', null, 'Windows', '2026-10-01T10:00:00Z', '111122223333', 'eu-west-2', 'arn:2', '{}')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	port, _ := strconv.Atoi(p[1])
	cfg := adapter.Config{Values: map[string]any{"host": p[0], "port": port, "database": "postgres", "user": p[2], "sslMode": "disable",
		"presets": []any{"aws_ec2_instance"},
		"queries": `queries:
  - name: regions
    sql: select distinct region, count(*) over (partition by region) as n from aws_ec2_instance
    items:
      - type: environment
        key: "region:{region}"
        fields: {name: "{region}", description: "{n} instances"}
`}, Secrets: map[string]string{"password": p[3]}}
	a, _ := adapter.Get("steampipe")
	checksOK(t, a.Check(context.Background(), cfg))
	conn := collector.Connection{Name: "steampipe", DisplayName: "Steampipe", Adapter: "steampipe", Config: cfg}
	items, res, err := collector.Collect(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]adapter.Item{}
	for _, it := range items {
		byKey[it.Key] = it
	}
	web := byKey["aws:ec2:i-1"]
	if web.Data["name"] != "web-prd-01" || web.Data["ipAddress"] != "10.0.0.1" || web.Data["launched"] != "2026-11-01" || len(web.Relations) != 1 {
		t.Fatalf("ec2 mapping: %+v", web)
	}
	if byKey["aws:ec2:i-2"].Data["name"] != "i-2" || byKey["region:eu-west-2"].Data["description"] != "2 instances" {
		t.Fatalf("items: %+v", items)
	}
	if strings.Join(res.Types, ",") != "cloud_account,environment,server" {
		t.Fatalf("types: %v", res.Types)
	}
	// Queries are read-only: a write fails.
	write := adapter.Config{Values: map[string]any{"host": p[0], "port": port, "database": "postgres", "user": p[2], "sslMode": "disable",
		"queries": "queries:\n  - name: w\n    sql: insert into aws_ec2_instance (instance_id) values ('x') returning instance_id\n    items: [{type: server, key: '{instance_id}', fields: {name: '{instance_id}'}}]\n"},
		Secrets: map[string]string{"password": p[3]}}
	if _, _, err := adapter.Run(context.Background(), a, write, 0); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("expected a read-only error, got %v", err)
	}
	h := adaptertest.New(t)
	if r := h.Run(conn); r.New != len(items)-1 { // the account appears on two rows: one record
		t.Fatalf("send: %+v (%d items)", r, len(items))
	}
}

// An API that ignores the paging parameter returns the same page forever;
// the adapter stops at the repeat with a clear error (found by the harness).
func TestRESTStopsWhenAPageRepeats(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "1", "name": "a"}, map[string]any{"id": "2", "name": "b"}}})
	}))
	defer srv.Close()
	adapters.HTTPClient = srv.Client()
	defer func() { adapters.HTTPClient = nil }()
	def := `requests:
  - name: servers
    path: /servers
    items: data
    paginate: {type: offset, param: offset, size: 2}
items:
  - from: servers
    type: server
    key: "{id}"
    fields: {name: "{name}"}
`
	conn := collector.Connection{Name: "same", Adapter: "rest", Config: adapter.Config{Values: map[string]any{"baseUrl": srv.URL, "definition": def}}}
	_, _, err := collector.Collect(context.Background(), conn)
	if err == nil || !strings.Contains(err.Error(), "same as the page before") || calls != 2 {
		t.Fatalf("calls %d, err %v", calls, err)
	}
}
