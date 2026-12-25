package adapters_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

func basic(r *http.Request, user, pass string) bool {
	u, p, ok := r.BasicAuth()
	return ok && u == user && p == pass
}

func TestTOPdeskAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if !basic(r, "taisclann", "app-pw") {
			http.Error(w, "{}", 401)
			return
		}
		q := r.URL.Query()
		if r.URL.Path != "/tas/api/assetmgmt/assets" || q.Get("archived") != "false" {
			http.NotFound(w, r)
			return
		}
		start, _ := strconv.Atoi(q.Get("pageStart"))
		switch q.Get("templateName") {
		case "Server":
			rows := []any{}
			if start == 0 {
				rows = append(rows, map[string]any{"id": "a1", "name": "EPR-DB-01", "ip-address": "10.0.0.20", "serial-number": "CZ123", "operating-system": "Windows Server 2019"},
					map[string]any{"id": "a2", "text": "PACS-01"})
			}
			writeJSON(w, map[string]any{"dataSet": rows})
		case "Application":
			if start > 0 {
				writeJSON(w, map[string]any{"dataSet": []any{}})
				return
			}
			writeJSON(w, map[string]any{"dataSet": []any{map[string]any{"id": "b1", "name": "Maternity system", "supplier": "Acme Health"}}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "topdesk", adapter.Config{Values: map[string]any{"url": srv.URL, "username": "taisclann", "serverTemplate": "Server", "applicationTemplate": "Application"},
		Secrets: map[string]string{"password": "app-pw"}}))
	if s := items["server/a1"]; s.Data["name"] != "epr-db-01" || s.Data["ipAddress"] != "10.0.0.20" || s.Data["serialNumber"] != "CZ123" || s.Data["os"] != "Windows Server 2019" {
		t.Fatalf("server %+v", s.Data)
	}
	if items["server/a2"].Data["name"] != "pacs-01" || items["application/b1"].Data["vendor"] != "Acme Health" {
		t.Fatalf("fallback name or application: %+v", items)
	}
}

func TestJiraAssetsAdapter(t *testing.T) {
	attr := func(name, v string) map[string]any {
		return map[string]any{"objectTypeAttribute": map[string]any{"name": name}, "objectAttributeValues": []any{map[string]any{"value": v, "displayValue": v}}}
	}
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if !basic(r, "it@example.org", "tok") || r.Method != "POST" || !strings.HasPrefix(r.URL.Path, "/jsm/assets/workspace/ws-1/v1/object/aql") {
			http.Error(w, "{}", 401)
			return
		}
		var b struct {
			QL string `json:"qlQuery"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		if r.URL.Query().Get("startAt") != "0" {
			writeJSON(w, map[string]any{"values": []any{}, "isLast": true})
			return
		}
		switch b.QL {
		case `objectType = "Server"`:
			writeJSON(w, map[string]any{"values": []any{map[string]any{"id": "11", "globalId": "ws-1:11", "label": "WEB-01", "attributes": []any{
				attr("IP Address", "10.1.1.1"), attr("Operating System", "Ubuntu 22.04"), attr("Serial Number", "SN9")}}}})
		case `objectType = "Business Service"`:
			writeJSON(w, map[string]any{"values": []any{map[string]any{"id": "12", "globalId": "ws-1:12", "label": "Patient Portal", "attributes": []any{attr("Owner", "Digital team")}}}})
		default:
			t.Errorf("query %q", b.QL)
			writeJSON(w, map[string]any{"values": []any{}})
		}
	})
	items := byKey(run(t, "jira-assets", adapter.Config{Values: map[string]any{"workspaceId": "ws-1", "email": "it@example.org", "applicationType": "Business Service", "apiUrl": srv.URL},
		Secrets: map[string]string{"apiToken": "tok"}}))
	if s := items["server/ws-1:11"]; s.Data["name"] != "web-01" || s.Data["ipAddress"] != "10.1.1.1" || s.Data["os"] != "Ubuntu 22.04" || s.Data["serialNumber"] != "SN9" {
		t.Fatalf("server %+v", s.Data)
	}
	if a := items["application/ws-1:12"]; a.Data["businessOwner"] != "Digital team" {
		t.Fatalf("application %+v", a.Data)
	}
}

func TestITopAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if !basic(r, "rest", "pw") || r.URL.Path != "/webservices/rest.php" || r.URL.Query().Get("version") != "1.3" {
			writeJSON(w, map[string]any{"code": 1, "message": "Error: Invalid login"})
			return
		}
		var j struct {
			Operation, Class, Key string
			Fields                string `json:"output_fields"`
		}
		_ = json.Unmarshal([]byte(r.URL.Query().Get("json_data")), &j)
		if j.Operation != "core/get" || !strings.Contains(j.Key, "status != 'obsolete'") || !strings.Contains(j.Key, "org_name = 'Example Trust'") {
			t.Errorf("query %+v", j)
		}
		obj := func(class, key string, f map[string]any) map[string]any {
			return map[string]any{"code": 0, "message": "", "class": class, "key": key, "fields": f}
		}
		switch j.Class {
		case "Server":
			writeJSON(w, map[string]any{"code": 0, "objects": map[string]any{"Server::5": obj("Server", "5", map[string]any{"name": "DB-01", "managementip": "10.2.0.5", "osfamily_name": "Linux", "osversion_name": "RHEL 9", "serialnumber": "X1", "cpu": "8"})}})
		case "VirtualMachine":
			writeJSON(w, map[string]any{"code": 0, "objects": map[string]any{"VirtualMachine::7": obj("VirtualMachine", "7", map[string]any{"name": "app-vm-01", "managementip": "10.2.0.7"})}})
		case "ApplicationSolution":
			writeJSON(w, map[string]any{"code": 0, "objects": map[string]any{"ApplicationSolution::9": obj("ApplicationSolution", "9", map[string]any{"name": "Pharmacy", "business_criticity": "high"})}})
		case "DBServer":
			writeJSON(w, map[string]any{"code": 0, "objects": map[string]any{"DBServer::11": obj("DBServer", "11", map[string]any{"name": "PGSQL on DB-01", "software_name": "PostgreSQL", "system_id": "5"})}})
		default:
			writeJSON(w, map[string]any{"code": 0, "objects": nil})
		}
	})
	items := byKey(run(t, "itop", adapter.Config{Values: map[string]any{"url": srv.URL, "username": "rest", "organisation": "Example Trust"}, Secrets: map[string]string{"password": "pw"}}))
	if s := items["server/ci:5"]; s.Data["name"] != "db-01" || s.Data["kind"] != "Physical" || s.Data["osVersion"] != "RHEL 9" || s.Data["cpu"] != 8.0 {
		t.Fatalf("server %+v", s.Data)
	}
	if items["server/ci:7"].Data["kind"] != "Virtual machine" || items["application/ci:9"].Data["criticality"] != "C1 Business critical" {
		t.Fatal("vm or application")
	}
	if d := items["database/ci:11"]; d.Data["engine"] != "PostgreSQL" || len(d.Relations) != 1 || d.Relations[0].ToKey != "ci:5" {
		t.Fatalf("database %+v", d)
	}
}

func TestFreshserviceAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if !basic(r, "fs-key", "X") {
			http.Error(w, "{}", 401)
			return
		}
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/api/v2/asset_types":
			if page != "1" {
				writeJSON(w, map[string]any{"asset_types": []any{}})
				return
			}
			writeJSON(w, map[string]any{"asset_types": []any{map[string]any{"id": 1, "name": "Server"}, map[string]any{"id": 2, "name": "Laptop"}}})
		case "/api/v2/assets":
			if r.URL.Query().Get("include") != "type_fields" || page != "1" {
				writeJSON(w, map[string]any{"assets": []any{}})
				return
			}
			writeJSON(w, map[string]any{"assets": []any{
				map[string]any{"id": 100, "name": "Server 1", "asset_type_id": 1, "type_fields": map[string]any{"hostname_1": "EPR-WEB-02", "ip_address_1": "10.3.0.2", "os_1": "Windows Server 2022", "serial_number_1": "S-77"}},
				map[string]any{"id": 101, "name": "Laptop 1", "asset_type_id": 2, "type_fields": map[string]any{"hostname_2": "LT-1"}},
			}})
		case "/api/v2/applications":
			if page != "1" {
				writeJSON(w, map[string]any{"applications": []any{}})
				return
			}
			writeJSON(w, map[string]any{"applications": []any{map[string]any{"id": 5, "name": "Adobe Acrobat", "installation_count": 340, "user_count": 300}}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "freshservice", adapter.Config{Values: map[string]any{"domain": srv.URL}, Secrets: map[string]string{"apiKey": "fs-key"}}))
	if s := items["server/asset:100"]; s.Data["name"] != "epr-web-02" || s.Data["ipAddress"] != "10.3.0.2" || s.Data["serialNumber"] != "S-77" {
		t.Fatalf("server %+v", s.Data)
	}
	if _, ok := items["server/asset:101"]; ok {
		t.Fatal("a laptop is not a server")
	}
	if a := items["application/software:5"]; a.Data["installedDevices"] != 340.0 {
		t.Fatalf("software %+v", a.Data)
	}
}

func TestBMCHelixAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/jwt/login" {
			_ = r.ParseForm()
			if r.PostForm.Get("username") != "cmdb-ro" || r.PostForm.Get("password") != "pw" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, "eyJ.helix.jwt")
			return
		}
		if r.Header.Get("Authorization") != "AR-JWT eyJ.helix.jwt" {
			w.WriteHeader(401)
			return
		}
		q, _ := url.ParseQuery(r.URL.RawQuery)
		if q.Get("offset") != "0" {
			writeJSON(w, map[string]any{"instances": []any{}})
			return
		}
		inst := func(id string, a map[string]any) map[string]any {
			a["InstanceId"] = id
			return map[string]any{"instance_id": id, "attributes": a}
		}
		switch r.URL.Path {
		case "/api/cmdb/v1.0/instances/BMC.ASSET/BMC.CORE/BMC_ComputerSystem":
			writeJSON(w, map[string]any{"num_matches": 2, "instances": []any{
				inst("OI-1", map[string]any{"Name": "EPR-APP-01", "HostName": "epr-app-01", "SerialNumber": "VMW-1", "isVirtual": "Yes"}),
				inst("OI-2", map[string]any{"Name": "OLD", "MarkAsDeleted": "Yes"}),
			}})
		case "/api/cmdb/v1.0/instances/BMC.ASSET/BMC.CORE/BMC_Application":
			writeJSON(w, map[string]any{"instances": []any{inst("OI-3", map[string]any{"Name": "Theatre Management", "ManufacturerName": "Acme", "VersionNumber": "5.2"})}})
		case "/api/cmdb/v1.0/instances/BMC.ASSET/BMC.CORE/BMC_Database":
			writeJSON(w, map[string]any{"instances": []any{inst("OI-4", map[string]any{"Name": "EPRDB", "ManufacturerName": "Oracle", "VersionNumber": "19c"})}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "bmc-helix", adapter.Config{Values: map[string]any{"url": srv.URL, "username": "cmdb-ro"}, Secrets: map[string]string{"password": "pw"}}))
	if s := items["server/OI-1"]; s.Data["name"] != "epr-app-01" || s.Data["kind"] != "Virtual machine" || s.Data["serialNumber"] != "VMW-1" {
		t.Fatalf("server %+v", s.Data)
	}
	if _, ok := items["server/OI-2"]; ok {
		t.Fatal("deleted CIs are left out")
	}
	if items["application/OI-3"].Data["version"] != "5.2" || items["database/OI-4"].Data["engineVersion"] != "19c" {
		t.Fatal("application or database")
	}
	a, _ := adapter.Get("bmc-helix")
	if c := a.Check(t.Context(), adapter.Config{Values: map[string]any{"url": srv.URL, "username": "cmdb-ro"}, Secrets: map[string]string{"password": "wrong"}}); c[0].OK {
		t.Fatalf("wrong password: %+v", c)
	}
}
