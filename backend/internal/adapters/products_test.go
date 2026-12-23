package adapters_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
)

func fake(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	adapters.HTTPClient = srv.Client()
	t.Cleanup(func() { adapters.HTTPClient = nil })
	return srv
}

func run(t *testing.T, name string, cfg adapter.Config) []adapter.Item {
	t.Helper()
	a, ok := adapter.Get(name)
	if !ok {
		t.Fatalf("adapter %s not registered", name)
	}
	checksOK(t, a.Check(context.Background(), cfg))
	items, _, err := adapter.Run(context.Background(), a, cfg, 0)
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func byKey(items []adapter.Item) map[string]adapter.Item {
	out := map[string]adapter.Item{}
	for _, it := range items {
		out[it.Type+"/"+it.Key] = it
	}
	return out
}

func page(rows []map[string]any, off, size int) []map[string]any {
	if off >= len(rows) {
		return []map[string]any{}
	}
	return rows[off:min(off+size, len(rows))]
}

func TestServiceNowAdapter(t *testing.T) {
	tables := map[string][]map[string]any{
		"cmdb_ci_server": {
			{"sys_id": "s1", "name": "EPR-PRD-APP01", "ip_address": "10.1.0.10", "os": "Linux Red Hat", "os_version": "9.4", "serial_number": "SN1", "cpu_count": "8", "virtual": "true", "support_group": "Infrastructure"},
			{"sys_id": "s2", "name": "EPR-PRD-DB01", "os": "Windows 2022 Datacenter", "virtual": "false"},
		},
		"cmdb_ci_appl":         {{"sys_id": "a1", "name": "EPR application server", "version": "4.2", "manufacturer": "Example Health"}},
		"cmdb_ci_business_app": {{"sys_id": "b1", "name": "Electronic Patient Record", "business_criticality": "1 - most critical", "owned_by": "Chief Clinical Information Officer"}},
		"cmdb_ci_db_instance":  {{"sys_id": "d1", "name": "EPR", "sys_class_name": "MSSQL Instance", "version": "16"}},
		"cmdb_rel_ci":          {{"parent": "a1", "child": "s1"}, {"parent": "d1", "child": "s2"}, {"parent": "a1", "child": "s2"}},
	}
	var queries []string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "taisclann" || p != "pw" {
			http.Error(w, `{"error":{"message":"User Not Authenticated"}}`, 401)
			return
		}
		table := strings.TrimPrefix(r.URL.Path, "/api/now/table/")
		rows, ok := tables[table]
		if !ok {
			http.NotFound(w, r)
			return
		}
		queries = append(queries, r.URL.Query().Get("sysparm_query"))
		off, _ := strconv.Atoi(r.URL.Query().Get("sysparm_offset"))
		_ = json.NewEncoder(w).Encode(map[string]any{"result": page(rows, off, 500)})
	})
	cfg := adapter.Config{Values: map[string]any{"instanceUrl": srv.URL, "username": "taisclann"}, Secrets: map[string]string{"password": "pw"}}
	items := byKey(run(t, "servicenow", cfg))
	if len(items) != 5 {
		t.Fatalf("want 2 servers, 2 applications and a database, got %d: %v", len(items), items)
	}
	s1 := items["server/s1"]
	if s1.Data["name"] != "epr-prd-app01" || s1.Data["kind"] != "Virtual machine" || s1.Data["cpu"] != 8.0 || s1.Data["technicalOwner"] != "Infrastructure" {
		t.Fatalf("server: %v", s1.Data)
	}
	if items["server/s2"].Data["kind"] != "Physical" {
		t.Fatalf("physical server: %v", items["server/s2"].Data)
	}
	app := items["application/a1"]
	if len(app.Relations) != 2 || app.Relations[0].ToKey != "s1" || app.Relations[1].ToKey != "s2" {
		t.Fatalf("runs-on relations: %v", app.Relations)
	}
	if ba := items["application/ba:b1"]; ba.Data["criticality"] != "C1 Business critical" || ba.Data["businessOwner"] == nil {
		t.Fatalf("business application: %v", ba.Data)
	}
	if db := items["database/d1"]; db.Data["engine"] != "MSSQL Instance" || len(db.Relations) != 1 || db.Relations[0].ToKey != "s2" {
		t.Fatalf("database: %v %v", db.Data, db.Relations)
	}
	if !strings.Contains(strings.Join(queries, " "), "install_status!=7") {
		t.Fatalf("retired CIs should be filtered out: %v", queries)
	}
	// A wrong password is a clear refusal at the check.
	a, _ := adapter.Get("servicenow")
	bad := adapter.Config{Values: cfg.Values, Secrets: map[string]string{"password": "no"}}
	for _, c := range a.Check(context.Background(), bad) {
		if !c.OK && strings.Contains(c.Detail, "refused") {
			return
		}
	}
	t.Fatal("expected the check to report the refusal")
}

func TestLansweeperAdapter(t *testing.T) {
	assets := []map[string]any{
		{"key": "k1", "assetBasicInfo": map[string]any{"name": "FS-PRD-FILE01", "type": "Windows", "ipAddress": "10.2.0.5"}, "operatingSystem": map[string]any{"caption": "Microsoft Windows Server 2019 Standard", "version": "10.0.17763"}, "assetCustom": map[string]any{"serialNumber": "VMW-1"}},
		{"key": "k2", "assetBasicInfo": map[string]any{"name": "core-sw-01", "type": "Switch", "ipAddress": "10.0.0.2"}, "assetCustom": map[string]any{"manufacturer": "Cisco", "model": "C9300", "firmwareVersion": "17.9.4"}},
		{"key": "k3", "assetBasicInfo": map[string]any{"name": "WARD-PC-17", "type": "Windows"}, "operatingSystem": map[string]any{"caption": "Microsoft Windows 11 Enterprise"}},
		{"key": "k4", "assetBasicInfo": map[string]any{"name": "web-proxy", "type": "Linux"}, "operatingSystem": map[string]any{"caption": "Ubuntu 22.04"}},
	}
	pages := 0
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token pat-1" || r.URL.Path != "/api/v2/graphql" || r.Method != "POST" {
			http.Error(w, `{"errors":[{"message":"unauthorised"}]}`, 401)
			return
		}
		var body struct{ Query string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !strings.Contains(body.Query, `site(id: "site-123")`) {
			http.Error(w, "wrong site", 400)
			return
		}
		pages++
		off, next := 0, "c2"
		if strings.Contains(body.Query, "page: NEXT") {
			if !strings.Contains(body.Query, `cursor: "c2"`) {
				http.Error(w, "wrong cursor", 400)
				return
			}
			off, next = 2, ""
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"site": map[string]any{"assetResources": map[string]any{
			"total": len(assets), "pagination": map[string]any{"next": next}, "items": page(assets, off, 2)}}}})
	})
	cfg := adapter.Config{Values: map[string]any{"apiUrl": srv.URL, "siteId": "site-123"}, Secrets: map[string]string{"token": "pat-1"}}
	items := byKey(run(t, "lansweeper", cfg))
	if pages < 2 {
		t.Fatalf("the cursor was not followed: %d pages", pages)
	}
	if len(items) != 3 || items["server/k3"].Key != "" {
		t.Fatalf("want two servers and a switch, no workstation: %v", items)
	}
	if sw := items["network_device/k2"]; sw.Data["kind"] != "Switch" || sw.Data["make"] != "Cisco C9300" || sw.Data["firmware"] != "17.9.4" {
		t.Fatalf("switch: %v", sw.Data)
	}
	if s := items["server/k1"]; s.Data["name"] != "fs-prd-file01" || s.Data["osVersion"] != "10.0.17763" {
		t.Fatalf("server: %v", s.Data)
	}
	if a, _ := adapter.Get("lansweeper"); a.Check(context.Background(), adapter.Config{Values: map[string]any{"siteId": "bad id!"}, Secrets: map[string]string{"token": "x"}})[0].OK {
		t.Fatal("a bad site ID should be refused")
	}
}

func TestIntuneAdapter(t *testing.T) {
	detected := []map[string]any{
		{"id": "d1", "displayName": "Electronic Patient Record Client", "version": "4.2", "publisher": "Example Health", "deviceCount": 3},
		{"id": "d2", "displayName": "Electronic Patient Record Client", "version": "4.1", "publisher": "Example Health", "deviceCount": 1},
		{"id": "d3", "displayName": "Microsoft Visual C++ 2022 X64", "version": "14.3", "deviceCount": 9},
		{"id": "d4", "displayName": "Rare Tool", "version": "1", "deviceCount": 1},
	}
	devices := map[string][]map[string]any{
		"d1": {{"id": "m1", "userPrincipalName": "a@trust.example"}, {"id": "m2", "userPrincipalName": "b@trust.example"}, {"id": "m3", "userPrincipalName": "c@trust.example"}},
		"d2": {{"id": "m4", "userPrincipalName": "d@trust.example"}},
	}
	users := []map[string]any{
		{"userPrincipalName": "A@trust.example", "department": "Clinical Services"}, {"userPrincipalName": "b@trust.example", "department": "Clinical Services"},
		{"userPrincipalName": "c@trust.example", "department": "Clinical Services"}, {"userPrincipalName": "d@trust.example", "department": "Pharmacy"},
	}
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_ = r.ParseForm()
			if r.Form.Get("client_secret") != "s3cret" {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_client"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "graph-token"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer graph-token" {
			http.Error(w, "{}", 401)
			return
		}
		var value []map[string]any
		next := ""
		switch {
		case r.URL.Path == "/v1.0/deviceManagement/detectedApps":
			// two pages, to follow @odata.nextLink
			if r.URL.Query().Get("$skiptoken") == "" {
				value, next = detected[:2], base+"/v1.0/deviceManagement/detectedApps?$skiptoken=2"
			} else {
				value = detected[2:]
			}
		case strings.HasPrefix(r.URL.Path, "/v1.0/deviceManagement/detectedApps/"):
			value = devices[strings.Split(strings.TrimPrefix(r.URL.Path, "/v1.0/deviceManagement/detectedApps/"), "/")[0]]
		case r.URL.Path == "/v1.0/users":
			value = users
		default:
			http.NotFound(w, r)
			return
		}
		out := map[string]any{"value": value}
		if next != "" {
			out["@odata.nextLink"] = next
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	base = srv.URL
	cfg := adapter.Config{Values: map[string]any{"tenantId": "t1", "clientId": "c1", "authorityUrl": srv.URL, "graphUrl": srv.URL, "minDevices": 2, "minDepartmentDevices": 1},
		Secrets: map[string]string{"clientSecret": "s3cret"}}
	items := byKey(run(t, "intune", cfg))
	epr := items["application/intune:software:electronic patient record client"]
	if epr.Data["installedDevices"] != 4.0 || epr.Data["version"] != nil || epr.Data["installedVersions"] != "4.2 (3), 4.1 (1)" || epr.Data["vendor"] != "Example Health" {
		t.Fatalf("EPR client: %v", epr.Data)
	}
	du, _ := epr.Data["departmentDevices"].(map[string]any)
	if du["Clinical Services"] != 3.0 || du["Pharmacy"] != 1.0 || len(epr.Relations) != 2 {
		t.Fatalf("departments: %v %v", epr.Data["departmentDevices"], epr.Relations)
	}
	for k := range items {
		if strings.Contains(k, "visual c++") || strings.Contains(k, "rare tool") {
			t.Fatalf("%s should have been left out", k)
		}
	}
	if items["organisation/"+epr.Relations[0].ToKey].Data["name"] == nil {
		t.Fatalf("departments are emitted as organisations: %v", items)
	}
	// Without departments: counts come from Intune's own figures.
	cfg.Values["departments"] = false
	items = byKey(run(t, "intune", cfg))
	if epr := items["application/intune:software:electronic patient record client"]; epr.Data["installedDevices"] != 4.0 || epr.Relations != nil {
		t.Fatalf("without departments: %v", epr)
	}
}

func TestJamfAdapter(t *testing.T) {
	computers := []map[string]any{}
	for i := 0; i < 150; i++ { // four capped pages
		dept := "1"
		if i >= 140 {
			dept = "2"
		}
		apps := []any{
			map[string]any{"name": "Safari.app", "version": "18.1", "bundleId": "com.apple.Safari"},
			map[string]any{"name": "Rota Planner.app", "version": "3.0", "bundleId": "com.example.rota"},
		}
		if i < 10 {
			apps = append(apps, map[string]any{"name": "Visio Viewer.app", "version": "1.0", "bundleId": "com.example.visio"})
		}
		computers = append(computers, map[string]any{"id": strconv.Itoa(i), "general": map[string]any{"name": "mac-" + strconv.Itoa(i)},
			"userAndLocation": map[string]any{"departmentId": dept}, "applications": apps})
	}
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jamf/api/oauth/token" {
			_ = r.ParseForm()
			if r.Form.Get("client_id") != "jamf-client" || r.Form.Get("client_secret") != "jamf-secret" {
				http.Error(w, `{"error":"invalid_client"}`, 401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "jamf-token", "expires_in": 60})
			return
		}
		if r.Header.Get("Authorization") != "Bearer jamf-token" {
			http.Error(w, "{}", 401)
			return
		}
		// Served under a path, as behind a reverse proxy, to test that a base
		// URL's path is kept along with the request's query string.
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/jamf")
		p, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("page-size"))
		size = min(size, 40) // a server that caps its pages below the size asked for
		switch r.URL.Path {
		case "/api/v1/computers-inventory":
			if len(r.URL.Query()["section"]) != 3 {
				http.Error(w, "sections", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"totalCount": len(computers), "results": page(computers, p*size, size)})
		case "/api/v1/departments":
			_ = json.NewEncoder(w).Encode(map[string]any{"totalCount": 2, "results": page([]map[string]any{{"id": "1", "name": "Workforce"}, {"id": "2", "name": "Finance"}}, p*size, size)})
		default:
			http.NotFound(w, r)
		}
	})
	cfg := adapter.Config{Values: map[string]any{"url": srv.URL + "/jamf", "clientId": "jamf-client"}, Secrets: map[string]string{"clientSecret": "jamf-secret"}}
	items := byKey(run(t, "jamf", cfg))
	rota := items["application/jamf:software:rota planner"]
	if rota.Data["installedMacs"] != 150.0 || rota.Data["installedMacVersions"] != "3.0 (150)" || rota.Data["name"] != "Rota Planner" {
		t.Fatalf("all 150 Macs across both pages: %v", rota.Data)
	}
	if du, _ := rota.Data["departmentMacs"].(map[string]any); du["Workforce"] != 140.0 || du["Finance"] != 10.0 {
		t.Fatalf("departments: %v", rota.Data["departmentMacs"])
	}
	if _, ok := items["application/jamf:software:safari"]; ok {
		t.Fatal("Apple's own apps are left out by default")
	}
	if v := items["application/jamf:software:visio viewer"]; v.Data["installedMacs"] != 10.0 {
		t.Fatalf("visio: %v", v.Data)
	}
}

func TestSteampipeNewPresets(t *testing.T) {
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
		`drop table if exists aws_route53_record, gcp_sql_database_instance`,
		// Columns as the plugins define them.
		`create table aws_route53_record (name text, zone_id text, type text, alias_target jsonb, set_identifier text, ttl text,
		   records jsonb, account_id text)`,
		`insert into aws_route53_record values
		   ('portal.example.org.', 'Z1', 'A', null, null, '300', '["10.0.0.5","10.0.0.6"]', '111122223333'),
		   ('www.example.org.', 'Z1', 'A', '{"DNSName":"lb-1.eu-west-2.elb.amazonaws.com."}', null, null, null, '111122223333')`,
		`create table gcp_sql_database_instance (name text, database_version text, state text, machine_type text, location text,
		   project text, ip_addresses jsonb)`,
		`insert into gcp_sql_database_instance values ('bi-prd-pg', 'POSTGRES_15', 'RUNNABLE', 'db-custom-2-7680', 'europe-west2',
		   'trust-analytics', '[{"ipAddress":"10.9.0.3","type":"PRIVATE"}]')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	port, _ := strconv.Atoi(p[1])
	cfg := adapter.Config{Values: map[string]any{"host": p[0], "port": port, "database": "postgres", "user": p[2], "sslMode": "disable",
		"presets": []any{"aws_route53_record", "gcp_sql_database_instance"}}, Secrets: map[string]string{"password": p[3]}}
	items := byKey(run(t, "steampipe", cfg))
	rec := items["dns_record/aws:route53:Z1:portal.example.org:A:"]
	if rec.Data["name"] != "portal.example.org" || rec.Data["value"] != "10.0.0.5, 10.0.0.6" || rec.Data["ttl"] != 300.0 {
		t.Fatalf("route 53: %v", items)
	}
	if alias := items["dns_record/aws:route53:Z1:www.example.org:A:"]; alias.Data["alias"] != "lb-1.eu-west-2.elb.amazonaws.com." {
		t.Fatalf("alias: %v", alias.Data)
	}
	sqlDB := items["database/gcp:sql:trust-analytics:bi-prd-pg"]
	if sqlDB.Data["engine"] != "POSTGRES" || sqlDB.Data["engineVersion"] != "15" || sqlDB.Data["endpoint"] != "10.9.0.3" {
		t.Fatalf("cloud sql: %v", sqlDB.Data)
	}
}
