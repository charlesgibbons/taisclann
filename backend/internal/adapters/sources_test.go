package adapters_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

const sampleState = `{"version": 4, "terraform_version": "1.9.5", "resources": [
 {"mode": "managed", "type": "aws_instance", "name": "web", "instances": [
   {"index_key": 0, "attributes": {"id": "i-1", "instance_type": "t3.large", "private_ip": "10.0.1.10", "availability_zone": "eu-west-2a", "tags": {"Name": "Portal-Web-01"}}},
   {"index_key": 1, "attributes": {"id": "i-2", "instance_type": "t3.large", "private_ip": "10.0.1.11", "tags": {"Name": "portal-web-02"}}}]},
 {"mode": "managed", "type": "aws_db_instance", "name": "db", "module": "module.data", "instances": [
   {"attributes": {"identifier": "portal-db", "engine": "postgres", "engine_version": "16.3", "allocated_storage": 100, "storage_encrypted": true, "password": "hunter2"}}]},
 {"mode": "managed", "type": "aws_route53_record", "name": "www", "instances": [
   {"attributes": {"fqdn": "portal.example.org", "type": "A", "records": ["203.0.113.5"], "ttl": 300}}]},
 {"mode": "data", "type": "aws_instance", "name": "other", "instances": [{"attributes": {"id": "i-9", "tags": {"Name": "not-ours"}}}]},
 {"mode": "managed", "type": "aws_iam_role", "name": "r", "instances": [{"attributes": {"name": "role"}}]}
]}`

func TestTerraformAdapter(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "portal-prod.tfstate"), []byte(sampleState), 0o600); err != nil {
		t.Fatal(err)
	}
	items := byKey(run(t, "terraform", adapter.Config{Values: map[string]any{"from": "files", "paths": []any{filepath.Join(dir, "*.tfstate")}, "repository": "github.com/trust/infra"}}))
	web := items["server/tf:portal-prod:aws_instance.web[0]"]
	if web.Data["name"] != "portal-web-01" || web.Data["ipAddress"] != "10.0.1.10" || !strings.Contains(web.Data["description"].(string), "aws_instance.web[0]") {
		t.Fatalf("web: %v", web.Data)
	}
	db := items["database/tf:portal-prod:module.data.aws_db_instance.db"]
	if db.Data["engine"] != "postgres" || db.Data["encryptedAtRest"] != "Yes" {
		t.Fatalf("db: %v", db.Data)
	}
	for _, it := range items {
		for _, v := range it.Data {
			if v == "hunter2" {
				t.Fatal("a secret from the state was copied")
			}
		}
	}
	if items["dns_record/tf:portal-prod:aws_route53_record.www"].Data["value"] != "203.0.113.5" {
		t.Fatal("dns record")
	}
	repo := items["repository/tf-repo:github.com/trust/infra:portal-prod"]
	if len(repo.Relations) != 4 || repo.Relations[0].Type != "builds" {
		t.Fatalf("repository: %v", repo)
	}
	if len(items) != 5 {
		t.Fatalf("data sources and other types should be left out: %d items", len(items))
	}

	// HCP Terraform.
	var srvURL string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tfc-token" {
			http.Error(w, "no", 401)
			return
		}
		switch r.URL.Path {
		case "/api/v2/organizations/trust/workspaces/portal-prod":
			writeJSON(w, map[string]any{"data": map[string]any{"id": "ws-1"}})
		case "/api/v2/workspaces/ws-1/current-state-version":
			writeJSON(w, map[string]any{"data": map[string]any{"attributes": map[string]any{"hosted-state-download-url": srvURL + "/state/sv-1"}}})
		case "/state/sv-1":
			w.Write([]byte(sampleState))
		default:
			http.NotFound(w, r)
		}
	})
	srvURL = srv.URL
	hcp := run(t, "terraform", adapter.Config{Values: map[string]any{"from": "hcp", "hcpUrl": srv.URL, "organization": "trust", "workspaces": []any{"portal-prod"}},
		Secrets: map[string]string{"token": "tfc-token"}})
	if len(hcp) != 4 {
		t.Fatalf("hcp: %d items", len(hcp))
	}
}

func TestOpenTelemetryAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/dependencies":
			if r.URL.Query().Get("lookback") != "86400000" {
				http.Error(w, "lookback", 400)
				return
			}
			writeJSON(w, map[string]any{"data": []any{
				map[string]any{"parent": "frontend", "child": "checkout", "callCount": 120},
				map[string]any{"parent": "checkout", "child": "payments", "callCount": 80},
				map[string]any{"parent": "loadgenerator", "child": "frontend", "callCount": 500},
				map[string]any{"parent": "checkout", "child": "checkout", "callCount": 5}}})
		case "/api/v1/query":
			if !strings.Contains(r.URL.Query().Get("query"), "traces_service_graph_request_total[24h]") {
				http.Error(w, "query", 400)
				return
			}
			writeJSON(w, map[string]any{"status": "success", "data": map[string]any{"result": []any{
				map[string]any{"metric": map[string]any{"client": "web", "server": "api"}, "value": []any{1.7e9, "42"}},
				map[string]any{"metric": map[string]any{"client": "api", "server": "db-proxy"}, "value": []any{1.7e9, "0.5"}}}}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "opentelemetry", adapter.Config{Values: map[string]any{"url": srv.URL, "exclude": []any{"loadgen"}}}))
	if len(items) != 3 || len(items["application/otel:frontend"].Relations) != 1 || items["application/otel:checkout"].Relations[0].ToKey != "otel:payments" {
		t.Fatalf("jaeger: %v", items)
	}
	prom := byKey(run(t, "opentelemetry", adapter.Config{Values: map[string]any{"backend": "prometheus", "url": srv.URL}}))
	if len(prom) != 2 || prom["application/otel:web"].Relations[0].ToKey != "otel:api" {
		t.Fatalf("prometheus (calls under one left out): %v", prom)
	}
}

func TestAxoniusAndFlexera(t *testing.T) {
	var offsets []float64
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/assets/devices":
			if r.Header.Get("api-key") != "AK" || r.Header.Get("api-secret") != "AS" {
				http.Error(w, "no", 401)
				return
			}
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			off := b["page"].(map[string]any)["offset"].(float64)
			offsets = append(offsets, off)
			var assets []any
			n := 500
			if off > 0 {
				n = 2
			}
			for i := 0; i < n; i++ {
				assets = append(assets, map[string]any{"internal_axon_id": fmt.Sprintf("ax%d-%d", int(off), i),
					"specific_data": map[string]any{"data": map[string]any{"hostname": fmt.Sprintf("HOST-%d-%d", int(off), i), "os": map[string]any{"type": "Windows"}}}})
			}
			writeJSON(w, map[string]any{"assets": assets})
		case "/oidc/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "RT" {
				http.Error(w, "bad grant", 400)
				return
			}
			writeJSON(w, map[string]any{"access_token": "AT", "expires_in": 3600})
		case "/graphql/v1/orgs/123/graphql":
			var b struct {
				Variables struct{ Offset int }
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			if r.Header.Get("Authorization") != "Bearer AT" {
				http.Error(w, "no", 401)
				return
			}
			if b.Variables.Offset > 0 {
				writeJSON(w, map[string]any{"data": map[string]any{"devices": []any{}}})
				return
			}
			writeJSON(w, map[string]any{"data": map[string]any{"devices": []any{map[string]any{"deviceId": 7, "name": "PACS-DB01", "operatingSystem": "Windows Server", "serialNumber": "SN7"}}}})
		default:
			http.NotFound(w, r)
		}
	})
	ax := run(t, "axonius", adapter.Config{Values: map[string]any{"url": srv.URL}, Secrets: map[string]string{"apiKey": "AK", "apiSecret": "AS"}})
	if len(ax) != 502 || offsets[len(offsets)-1] != 500 || offsets[len(offsets)-2] != 0 || ax[0].Data["name"] != "host-0-0" || ax[0].Data["os"] != "Windows" {
		t.Fatalf("axonius: %d items, offsets %v, first %v", len(ax), offsets, ax[0].Data)
	}
	fx := run(t, "flexera", adapter.Config{Values: map[string]any{"orgId": "123", "apiUrl": srv.URL, "loginUrl": srv.URL}, Secrets: map[string]string{"refreshToken": "RT"}})
	if len(fx) != 1 || fx[0].Data["name"] != "pacs-db01" || fx[0].Data["serialNumber"] != "SN7" {
		t.Fatalf("flexera: %v", fx)
	}
}
