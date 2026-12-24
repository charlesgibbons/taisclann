package adapters_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

func writeJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func TestOktaAdapter(t *testing.T) {
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "SSWS okta-token" {
			w.WriteHeader(401)
			writeJSON(w, map[string]any{"errorCode": "E0000011"})
			return
		}
		switch {
		case r.URL.Path == "/api/v1/users":
			writeJSON(w, []any{
				map[string]any{"id": "u1", "profile": map[string]any{"department": "Finance"}},
				map[string]any{"id": "u2", "profile": map[string]any{"department": "Finance"}},
				map[string]any{"id": "u3", "profile": map[string]any{"department": "HR"}},
			})
		case r.URL.Path == "/api/v1/apps":
			if r.URL.Query().Get("limit") != "1" && !strings.Contains(r.URL.Query().Get("filter"), "ACTIVE") {
				http.Error(w, "filter", 400)
				return
			}
			if r.URL.Query().Get("after") == "" { // two pages, through the Link header
				w.Header().Set("Link", `<`+base+`/api/v1/apps?after=x&limit=200&filter=status+eq+%22ACTIVE%22>; rel="next"`)
				writeJSON(w, []any{map[string]any{"id": "a1", "name": "workday", "label": "Workday", "signOnMode": "SAML_2_0"}})
				return
			}
			writeJSON(w, []any{map[string]any{"id": "a2", "name": "okta_enduser", "label": "Okta Dashboard"}, map[string]any{"id": "a3", "name": "zoom", "label": "Zoom", "signOnMode": "SAML_2_0"}})
		case strings.HasSuffix(r.URL.Path, "/users") && strings.HasPrefix(r.URL.Path, "/api/v1/apps/"):
			n := map[string]int{"a1": 3, "a3": 1}[strings.Split(r.URL.Path, "/")[4]]
			out := []any{}
			for i := 0; i < n; i++ {
				out = append(out, map[string]any{"id": i})
			}
			writeJSON(w, out)
		case r.URL.Path == "/api/v1/logs":
			writeJSON(w, []any{
				map[string]any{"published": "2027-01-02T09:00:00Z", "actor": map[string]any{"id": "u1"}, "outcome": map[string]any{"result": "SUCCESS"}, "target": []any{map[string]any{"id": "a1", "type": "AppInstance"}}},
				map[string]any{"published": "2027-01-03T09:00:00Z", "actor": map[string]any{"id": "u2"}, "outcome": map[string]any{"result": "SUCCESS"}, "target": []any{map[string]any{"id": "a1", "type": "AppInstance"}}},
				map[string]any{"published": "2027-01-04T09:00:00Z", "actor": map[string]any{"id": "u3"}, "outcome": map[string]any{"result": "FAILURE"}, "target": []any{map[string]any{"id": "a1", "type": "AppInstance"}}},
			})
		default:
			http.NotFound(w, r)
		}
	})
	base = srv.URL
	items := byKey(run(t, "okta", adapter.Config{Values: map[string]any{"domain": srv.URL, "minDepartmentUsers": 2}, Secrets: map[string]string{"token": "okta-token"}}))
	wd := items["saas/okta:app:a1"]
	if wd.Data["assignedUsers"] != 3.0 || wd.Data["activeUsers"] != 2.0 || wd.Data["lastUsed"] != "2027-01-03" {
		t.Fatalf("Workday: %v", wd.Data)
	}
	if du, _ := wd.Data["departmentUsers"].(map[string]any); du["Finance"] != 2.0 || len(wd.Relations) != 1 {
		t.Fatalf("departments: %v %v", wd.Data["departmentUsers"], wd.Relations)
	}
	if _, ok := items["saas/okta:app:a2"]; ok {
		t.Fatal("Okta's own apps are left out")
	}
	if _, ok := items["saas/okta:app:a3"]; !ok {
		t.Fatal("the second page was not read")
	}
	a, _ := adapter.Get("okta")
	if a.Check(context.Background(), adapter.Config{Values: map[string]any{"domain": srv.URL}, Secrets: map[string]string{"token": "bad"}})[0].OK {
		t.Fatal("a wrong token should fail the check")
	}
}

func TestGoogleWorkspaceAdapter(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = r.ParseForm()
			parts := strings.Split(r.Form.Get("assertion"), ".")
			if len(parts) != 3 {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
			sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
			claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
			var c map[string]any
			_ = json.Unmarshal(claims, &c)
			if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil || c["sub"] != "admin@example.org" || c["aud"] != base+"/token" {
				w.WriteHeader(400)
				writeJSON(w, map[string]any{"error": "unauthorized_client", "error_description": "Client is unauthorized"})
				return
			}
			writeJSON(w, map[string]any{"access_token": "google-token"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer google-token" {
			http.Error(w, "{}", 401)
			return
		}
		switch {
		case r.URL.Path == "/admin/directory/v1/users":
			if r.URL.Query().Get("pageToken") == "" && r.URL.Query().Get("maxResults") != "1" {
				writeJSON(w, map[string]any{"nextPageToken": "p2", "users": []any{
					map[string]any{"id": "1", "primaryEmail": "a@example.org", "organizations": []any{map[string]any{"department": "Estates"}}},
					map[string]any{"id": "2", "primaryEmail": "b@example.org", "orgUnitPath": "/Staff/Estates"},
				}})
				return
			}
			writeJSON(w, map[string]any{"users": []any{
				map[string]any{"id": "3", "primaryEmail": "c@example.org", "orgUnitPath": "/Staff/Pharmacy"},
				map[string]any{"id": "4", "primaryEmail": "d@example.org", "suspended": true},
			}})
		case strings.HasSuffix(r.URL.Path, "/tokens"):
			miro := map[string]any{"clientId": "c-miro", "displayText": "Miro", "scopes": []any{"openid", "email"}}
			native := map[string]any{"clientId": "c-app", "displayText": "Some Phone App", "nativeApp": true}
			writeJSON(w, map[string]any{"items": []any{miro, native}})
		default:
			http.NotFound(w, r)
		}
	})
	base = srv.URL
	keyJSON, _ := json.Marshal(map[string]any{"client_email": "sa@proj.iam.gserviceaccount.com", "token_uri": srv.URL + "/token",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	cfg := adapter.Config{Values: map[string]any{"adminEmail": "admin@example.org", "apiUrl": srv.URL, "minUsers": 2, "minDepartmentUsers": 2},
		Secrets: map[string]string{"serviceAccountKey": string(keyJSON)}}
	items := byKey(run(t, "google-workspace", cfg))
	miro := items["saas/google:oauth:c-miro"]
	if miro.Data["grantedUsers"] != 3.0 || miro.Data["googleScopes"] != "email openid" {
		t.Fatalf("Miro (three active users, the suspended one left out): %v", miro.Data)
	}
	if du, _ := miro.Data["departmentUsers"].(map[string]any); du["Estates"] != 2.0 || du["Pharmacy"] != nil {
		t.Fatalf("departments from the department field and the org unit: %v", miro.Data["departmentUsers"])
	}
	if _, ok := items["saas/google:oauth:c-app"]; ok {
		t.Fatal("native apps are left out by default")
	}
	cfg.Values["adminEmail"] = "someone@example.org"
	a, _ := adapter.Get("google-workspace")
	if c := a.Check(context.Background(), cfg); c[0].OK || !strings.Contains(c[0].Detail, "domain-wide delegation") {
		t.Fatalf("a refused delegation should explain itself: %v", c)
	}
}

func graphToken(w http.ResponseWriter, r *http.Request, want string) bool {
	if !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
		return false
	}
	_ = r.ParseForm()
	if r.Form.Get("client_secret") != "s3cret" || r.Form.Get("scope") != want {
		w.WriteHeader(400)
		writeJSON(w, map[string]any{"error": "invalid_client", "error_description": "scope " + r.Form.Get("scope")})
		return true
	}
	writeJSON(w, map[string]any{"access_token": "ms-token"})
	return true
}

func TestDefenderAdapter(t *testing.T) {
	var srvURL string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if graphToken(w, r, "https://api.securitycenter.microsoft.com/.default") {
			return
		}
		if r.Header.Get("Authorization") != "Bearer ms-token" {
			http.Error(w, "{}", 401)
			return
		}
		switch r.URL.Path {
		case "/api/machines":
			writeJSON(w, map[string]any{"value": []any{
				map[string]any{"id": "m1", "computerDnsName": "EPR-PRD-APP01.trust.local", "osPlatform": "WindowsServer2022", "version": "21H2", "lastIpAddress": "10.1.0.10", "lastSeen": "2027-01-03T10:00:00Z", "healthStatus": "Active"},
				map[string]any{"id": "m2", "computerDnsName": "ward-pc-01", "osPlatform": "Windows11"},
				map[string]any{"id": "m3", "computerDnsName": "web-proxy", "osPlatform": "Linux"},
			}})
		case "/api/machines/m1/getmissingkbs":
			writeJSON(w, map[string]any{"value": []any{map[string]any{"id": "5034123", "cveAddressed": 12}, map[string]any{"id": "5034441", "cveAddressed": 3}}})
		case "/api/machines/m3/getmissingkbs":
			writeJSON(w, map[string]any{"value": []any{}})
		case "/api/Software":
			writeJSON(w, map[string]any{"value": []any{
				map[string]any{"id": "oracle-_-java", "name": "java_runtime_environment", "vendor": "oracle", "weaknesses": 23, "installedMachines": 40, "exposedMachines": 40, "publicExploit": true},
				map[string]any{"id": "x", "name": "microsoft_visual_c++_2015", "vendor": "microsoft", "installedMachines": 90},
			}})
		case "/api/vulnerabilities/machinesVulnerabilities":
			if r.URL.Query().Get("$skip") == "" {
				writeJSON(w, map[string]any{"@odata.nextLink": srvURL + "/api/vulnerabilities/machinesVulnerabilities?$top=10000&$skip=2", "value": []any{
					map[string]any{"cveId": "CVE-2023-21716", "machineId": "m1", "productName": "word", "productVendor": "microsoft"},
					map[string]any{"cveId": "CVE-2021-44228", "machineId": "m1", "productName": "java_runtime_environment", "productVendor": "oracle"},
				}})
				return
			}
			writeJSON(w, map[string]any{"value": []any{
				map[string]any{"cveId": "CVE-2024-1086", "machineId": "m1", "productName": "java_runtime_environment", "productVendor": "oracle"},
				map[string]any{"cveId": "CVE-2021-44228", "machineId": "m3", "productName": "java_runtime_environment", "productVendor": "oracle"},
				map[string]any{"cveId": "not-a-cve", "machineId": "m3"},
			}})
		default:
			http.NotFound(w, r)
		}
	})
	srvURL = srv.URL
	cfg := adapter.Config{Values: map[string]any{"tenantId": "t", "clientId": "c", "authorityUrl": srv.URL, "apiUrl": srv.URL}, Secrets: map[string]string{"clientSecret": "s3cret"}}
	items := byKey(run(t, "defender", cfg))
	if c := items["server/defender:machine:m1"].Data["cves"]; c != "CVE-2024-1086, CVE-2023-21716, CVE-2021-44228" {
		t.Fatalf("server CVEs, newest first, across pages: %v", c)
	}
	if c := items["application/defender:software:oracle-_-java"].Data["cves"]; c != "CVE-2024-1086, CVE-2021-44228" {
		t.Fatalf("software CVEs: %v", c)
	}
	m1 := items["server/defender:machine:m1"]
	if m1.Data["name"] != "epr-prd-app01" || m1.Data["missingUpdates"] != 2.0 || m1.Data["missingUpdateCves"] != 15.0 || m1.Data["patchStatus"] != "Behind" || m1.Data["lastSeen"] != "2027-01-03" {
		t.Fatalf("server: %v", m1.Data)
	}
	if items["server/defender:machine:m3"].Data["patchStatus"] != "Current" {
		t.Fatal("a server missing nothing is current")
	}
	if _, ok := items["server/defender:machine:m2"]; ok {
		t.Fatal("workstations are left out by default")
	}
	java := items["application/defender:software:oracle-_-java"]
	if java.Data["name"] != "Java Runtime Environment" || java.Data["vulnerabilities"] != 23.0 || java.Data["publicExploit"] != "Yes" {
		t.Fatalf("software: %v", java.Data)
	}
	if _, ok := items["application/defender:software:x"]; ok {
		t.Fatal("runtimes are left out")
	}
}

func TestM365UsageAdapter(t *testing.T) {
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if graphToken(w, r, base+"/.default") {
			return
		}
		if r.URL.Path == "/download/report.csv" {
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "the token must not follow the redirect", 400)
				return
			}
			w.Write([]byte("\ufeffReport Refresh Date,Exchange Active,Exchange Inactive,OneDrive Active,OneDrive Inactive,SharePoint Active,SharePoint Inactive,Skype For Business Active,Skype For Business Inactive,Yammer Active,Yammer Inactive,Teams Active,Teams Inactive,Office 365 Active,Office 365 Inactive,Report Period\n" +
				"2027-01-03,4100,300,3800,600,3500,900,0,0,0,0,4000,400,4300,100,30\n"))
			return
		}
		if r.Header.Get("Authorization") != "Bearer ms-token" {
			http.Error(w, "{}", 401)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1.0/reports/getOffice365ServicesUserCounts") {
			// A short-lived download address, as Graph gives.
			http.Redirect(w, r, base+"/download/report.csv", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	base = srv.URL
	cfg := adapter.Config{Values: map[string]any{"tenantId": "t", "clientId": "c", "authorityUrl": srv.URL, "graphUrl": srv.URL}, Secrets: map[string]string{"clientSecret": "s3cret"}}
	items := byKey(run(t, "m365-usage", cfg))
	teams := items["saas/m365:teams"]
	if teams.Data["activeUsers"] != 4000.0 || teams.Data["licensedUsers"] != 4400.0 || teams.Data["activeUsersPeriodDays"] != 30.0 || teams.Data["usageReportDate"] != "2027-01-03" {
		t.Fatalf("Teams: %v", teams.Data)
	}
	if _, ok := items["saas/m365:skype"]; ok {
		t.Fatal("a service nobody is licensed for is left out")
	}
	if len(items) != 4 {
		t.Fatalf("Exchange, OneDrive, SharePoint and Teams: %v", items)
	}
}

func TestVCenterAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" {
			if r.Method == "DELETE" {
				return
			}
			if u, p, _ := r.BasicAuth(); u != "ro@vsphere.local" || p != "pw" {
				http.Error(w, "{}", 401)
				return
			}
			writeJSON(w, "session-1")
			return
		}
		if r.Header.Get("vmware-api-session-id") != "session-1" {
			http.Error(w, "{}", 401)
			return
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/api/vcenter/cluster":
			writeJSON(w, []any{map[string]any{"cluster": "domain-c1", "name": "Production", "ha_enabled": true}})
		case "/api/vcenter/host":
			if q.Get("clusters") == "domain-c1" {
				writeJSON(w, []any{map[string]any{"host": "host-1"}})
				return
			}
			writeJSON(w, []any{map[string]any{"host": "host-1", "name": "ESX01.trust.local", "connection_state": "CONNECTED"}, map[string]any{"host": "host-2", "name": "esx-dr-01", "connection_state": "CONNECTED"}})
		case "/api/vcenter/vm":
			switch q.Get("hosts") {
			case "host-1":
				writeJSON(w, []any{map[string]any{"vm": "vm-10"}})
			case "host-2":
				writeJSON(w, []any{map[string]any{"vm": "vm-11"}})
			default:
				writeJSON(w, []any{
					map[string]any{"vm": "vm-10", "name": "EPR-APP", "power_state": "POWERED_ON", "cpu_count": 8, "memory_size_MiB": 32768},
					map[string]any{"vm": "vm-11", "name": "old-test", "power_state": "POWERED_OFF", "cpu_count": 2, "memory_size_MiB": 4096},
				})
			}
		case "/api/vcenter/vm/vm-10/guest/identity":
			writeJSON(w, map[string]any{"host_name": "epr-prd-app01.trust.local", "ip_address": "10.1.0.10", "full_name": map[string]any{"default_message": "Red Hat Enterprise Linux 9 (64-bit)"}})
		default:
			http.NotFound(w, r)
		}
	})
	host := strings.TrimPrefix(srv.URL, "https://")
	items := byKey(run(t, "vcenter", adapter.Config{Values: map[string]any{"url": srv.URL, "username": "ro@vsphere.local"}, Secrets: map[string]string{"password": "pw"}}))
	k := func(kind, id string) string { return "vcenter:" + host + ":" + kind + ":" + id }
	vm := items["server/"+k("vm", "vm-10")]
	if vm.Data["name"] != "epr-prd-app01" || vm.Data["memoryGb"] != 32.0 || vm.Data["os"] != "Red Hat Enterprise Linux 9 (64-bit)" || vm.Relations[0].ToKey != k("host", "host-1") {
		t.Fatalf("VM: %v %v", vm.Data, vm.Relations)
	}
	if items["server/"+k("vm", "vm-11")].Data["powerState"] != "POWERED_OFF" {
		t.Fatal("powered-off machines are included by default")
	}
	esx := items["server/"+k("host", "host-1")]
	if esx.Data["role"] != "VMware ESXi host" || len(esx.Relations) != 1 || esx.Relations[0].ToType != "cluster" {
		t.Fatalf("host: %v %v", esx.Data, esx.Relations)
	}
	if c := items["cluster/"+k("cluster", "domain-c1")]; c.Data["hosts"] != 1.0 || c.Data["highAvailability"] != "Yes" {
		t.Fatalf("cluster: %v", c.Data)
	}
}

func TestKubernetesAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-token" {
			http.Error(w, "{}", 401)
			return
		}
		switch r.URL.Path {
		case "/version":
			writeJSON(w, map[string]any{"gitVersion": "v1.31.2"})
		case "/api/v1/nodes":
			writeJSON(w, map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "aks-node-1"},
				"status": map[string]any{"nodeInfo": map[string]any{"osImage": "Ubuntu 22.04.5 LTS", "kubeletVersion": "v1.31.2"}, "capacity": map[string]any{"cpu": "4"},
					"addresses": []any{map[string]any{"type": "InternalIP", "address": "10.240.0.4"}}}}}})
		case "/api/v1/pods":
			pod := func(ns string, labels map[string]any, image, phase string) any {
				return map[string]any{"metadata": map[string]any{"namespace": ns, "labels": labels}, "spec": map[string]any{"containers": []any{map[string]any{"image": image}}}, "status": map[string]any{"phase": phase}}
			}
			if r.URL.Query().Get("continue") == "" {
				writeJSON(w, map[string]any{"metadata": map[string]any{"continue": "next"}, "items": []any{
					pod("portal", map[string]any{"app.kubernetes.io/part-of": "patient-portal"}, "acr.io/portal-web:2.4", "Running"),
					pod("portal", map[string]any{"app.kubernetes.io/part-of": "patient-portal"}, "acr.io/portal-api:2.4", "Running"),
				}})
				return
			}
			writeJSON(w, map[string]any{"items": []any{
				pod("kube-system", map[string]any{"app": "coredns"}, "coredns:1.11", "Running"),
				pod("portal", map[string]any{"app": "migrate"}, "acr.io/migrate:1", "Succeeded"),
				pod("default", map[string]any{}, "nginx", "Running"),
			}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "kubernetes", adapter.Config{Values: map[string]any{"apiServer": srv.URL, "clusterName": "Prod-AKS"}, Secrets: map[string]string{"token": "sa-token"}}))
	if c := items["cluster/k8s:prod-aks"]; c.Data["version"] != "1.31.2" || c.Data["hosts"] != 1.0 {
		t.Fatalf("cluster: %v", c.Data)
	}
	app := items["application/k8s:prod-aks:app:portal/patient-portal"]
	if app.Data["runningPods"] != 2.0 || app.Data["containerImages"] != "acr.io/portal-api:2.4, acr.io/portal-web:2.4" || app.Relations[0].ToKey != "k8s:prod-aks" {
		t.Fatalf("app: %v", app)
	}
	if len(items) != 3 {
		t.Fatalf("cluster, node and one application (system, finished and unlabelled pods left out): %v", items)
	}
	if n := items["server/k8s:prod-aks:node:aks-node-1"]; n.Data["ipAddress"] != "10.240.0.4" || n.Data["cpu"] != 4.0 {
		t.Fatalf("node: %v", n.Data)
	}
}

func TestCodeHostingAdapters(t *testing.T) {
	var base string
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/trust/properties/values":
			writeJSON(w, []any{map[string]any{"repository_name": "portal-web", "properties": []any{map[string]any{"property_name": "application", "value": "Patient Portal"}}}})
		case r.URL.Path == "/orgs/trust/repos":
			if r.Header.Get("Authorization") != "Bearer gh-token" {
				http.Error(w, "{}", 401)
				return
			}
			if r.URL.Query().Get("page") == "" {
				w.Header().Set("Link", `<`+base+`/orgs/trust/repos?page=2&per_page=100>; rel="next"`)
				writeJSON(w, []any{
					map[string]any{"id": 1, "name": "portal-web", "html_url": "https://github.com/trust/portal-web", "language": "TypeScript", "visibility": "private", "pushed_at": "2027-01-02T10:00:00Z", "default_branch": "main"},
					map[string]any{"id": 2, "name": "portal-api", "html_url": "https://github.com/trust/portal-api", "topics": []any{"app-patient-portal"}},
				})
				return
			}
			writeJSON(w, []any{map[string]any{"id": 3, "name": "old-thing", "archived": true}, map[string]any{"id": 4, "name": "infra", "html_url": "https://github.com/trust/infra"}})
		case strings.HasPrefix(r.URL.Path, "/api/v4/groups/"):
			if r.Header.Get("PRIVATE-TOKEN") != "gl-token" || r.URL.Path != "/api/v4/groups/trust/digital/projects" && r.URL.RawPath != "/api/v4/groups/trust%2Fdigital/projects" {
				http.Error(w, "{}", 401)
				return
			}
			if r.URL.Query().Get("page") == "1" {
				w.Header().Set("X-Next-Page", "2")
				writeJSON(w, []any{map[string]any{"id": 7, "path_with_namespace": "trust/digital/rota", "web_url": "https://gitlab.com/trust/digital/rota", "topics": []any{"app-rota-planner"}, "last_activity_at": "2026-12-01T00:00:00Z", "visibility": "internal"}})
				return
			}
			writeJSON(w, []any{map[string]any{"id": 8, "path_with_namespace": "trust/digital/tools", "web_url": "https://gitlab.com/trust/digital/tools"}})
		case r.URL.Path == "/trust/_apis/git/repositories":
			if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(":ado-pat")) {
				http.Error(w, "{}", 401)
				return
			}
			writeJSON(w, map[string]any{"count": 2, "value": []any{
				map[string]any{"id": "r1", "name": "epr-interfaces", "webUrl": "https://dev.azure.com/trust/EPR/_git/epr-interfaces", "defaultBranch": "refs/heads/main", "project": map[string]any{"name": "EPR", "visibility": "private", "lastUpdateTime": "2026-11-30T00:00:00Z"}},
				map[string]any{"id": "r2", "name": "old", "isDisabled": true, "project": map[string]any{"name": "EPR"}},
			}})
		default:
			http.NotFound(w, r)
		}
	})
	base = srv.URL
	gh := byKey(run(t, "github", adapter.Config{Values: map[string]any{"org": "trust", "apiUrl": srv.URL}, Secrets: map[string]string{"token": "gh-token"}}))
	if gh["repository/github:repo:1"].Data["lastActivity"] != "2027-01-02" || gh["repository/github:repo:1"].Data["visibility"] != "Private" {
		t.Fatalf("repo: %v", gh["repository/github:repo:1"].Data)
	}
	// One application, built by two repositories: by custom property and by topic.
	if pp := gh["application/github:app:patient portal"]; pp.Data["name"] != "Patient Portal" || len(gh["repository/github:repo:2"].Relations) != 1 {
		t.Fatalf("application: %v", gh)
	}
	if _, ok := gh["repository/github:repo:3"]; ok || len(gh) != 4 {
		t.Fatalf("three repositories (archived left out) and one application: %v", gh)
	}
	gl := byKey(run(t, "gitlab", adapter.Config{Values: map[string]any{"url": srv.URL, "group": "trust/digital"}, Secrets: map[string]string{"token": "gl-token"}}))
	if gl["application/gitlab:app:rota planner"].Data["name"] != "Rota Planner" || gl["repository/gitlab:repo:7"].Data["visibility"] != "Internal" || len(gl) != 3 {
		t.Fatalf("gitlab: %v", gl)
	}
	ado := byKey(run(t, "azure-devops", adapter.Config{Values: map[string]any{"organisation": "trust", "apiUrl": srv.URL, "projectIsApplication": true}, Secrets: map[string]string{"token": "ado-pat"}}))
	if r := ado["repository/azure-devops:repo:r1"]; r.Data["defaultBranch"] != "main" || r.Data["owners"] != "EPR" || len(ado) != 2 {
		t.Fatalf("azure devops: %v", ado)
	}
}

func TestWindowsExports(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Format(time.RFC3339)
	sccm := filepath.Join(dir, "sccm.json")
	_ = os.WriteFile(sccm, []byte("\ufeff"+`{"format":"taisclann-sccm/1","generatedAt":"`+now+`","siteCode":"P01",
	  "servers":[{"name":"fs-prd-file01","os":"Microsoft Windows Server 2019 Standard","osVersion":"10.0.17763","ipAddresses":["10.2.0.5"],"lastPatched":"2026-12-12","serialNumber":"VMW-1"}],
	  "software":[{"name":"Electronic Patient Record Client","publisher":"Example Health","devices":120,"versions":{"2026.3":100,"2026.2":20}},
	              {"name":"Microsoft Visual C++ 2019 Redistributable","devices":400,"versions":{"14.2":400}},{"name":"Rare","devices":1,"versions":{"1":1}}]}`), 0o600)
	items := byKey(run(t, "sccm", adapter.Config{Values: map[string]any{"path": sccm}}))
	if s := items["server/sccm:p01:fs-prd-file01"]; s.Data["lastPatched"] != "2026-12-12" || s.Data["ipAddress"] != "10.2.0.5" || s.Match[0].Field != "serialNumber" {
		t.Fatalf("server: %v", s)
	}
	if a := items["application/sccm:p01:software:electronic patient record client"]; a.Data["sccmDevices"] != 120.0 || a.Data["sccmVersions"] != "2026.3 (100), 2026.2 (20)" || len(items) != 2 {
		t.Fatalf("software: %v", items)
	}
	// A stale export fails the check and the run.
	old := filepath.Join(dir, "old.json")
	_ = os.WriteFile(old, []byte(`{"format":"taisclann-sccm/1","generatedAt":"2026-01-01T00:00:00Z"}`), 0o600)
	a, _ := adapter.Get("sccm")
	if c := a.Check(context.Background(), adapter.Config{Values: map[string]any{"path": old}}); c[0].OK || !strings.Contains(c[0].Detail, "scheduled task") {
		t.Fatalf("stale: %v", c)
	}
	if _, _, err := adapter.Run(context.Background(), a, adapter.Config{Values: map[string]any{"path": old}}, 0); err == nil {
		t.Fatal("a stale export should fail the run")
	}
	if c := a.Check(context.Background(), adapter.Config{Values: map[string]any{"path": filepath.Join(dir, "none.json")}}); c[0].OK || !strings.Contains(c[0].Detail, "mounted") {
		t.Fatalf("missing: %v", c)
	}
	hv := filepath.Join(dir, "hv.json")
	_ = os.WriteFile(hv, []byte(`{"format":"taisclann-hyperv/1","generatedAt":"`+now+`","source":"hyperv",
	  "clusters":[{"name":"HVCLUS01","nodes":2}],
	  "hosts":[{"name":"hv01","cluster":"hvclus01","os":"Windows Server 2022 Datacenter","cpu":64,"memoryGb":512,"serialNumber":"CZ1"}],
	  "vms":[{"id":"6F2A","name":"int-prd-app01","host":"hv01","cluster":"hvclus01","cpu":4,"memoryGb":16,"state":"Running","ipAddresses":["10.3.0.7"]}]}`), 0o600)
	h := byKey(run(t, "hyperv", adapter.Config{Values: map[string]any{"path": hv}}))
	vm := h["server/hyperv:vm:6f2a"]
	if vm.Data["ipAddress"] != "10.3.0.7" || vm.Relations[0].ToKey != "hyperv:host:hv01" || h["server/hyperv:host:hv01"].Relations[0].ToKey != "hyperv:cluster:hvclus01" || h["cluster/hyperv:cluster:hvclus01"].Data["hosts"] != 2.0 {
		t.Fatalf("hyper-v: %v", h)
	}
	if c := a.Check(context.Background(), adapter.Config{Values: map[string]any{"path": hv}}); c[0].OK || !strings.Contains(c[0].Detail, "format") {
		t.Fatalf("the wrong format should be refused: %v", c)
	}
}

func TestODSAdapter(t *testing.T) {
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ORD/2-0-0/organisations/RJ1":
			writeJSON(w, map[string]any{"Organisation": map[string]any{"Name": "GUY'S AND ST THOMAS' NHS FOUNDATION TRUST", "OrgId": map[string]any{"extension": "RJ1"}, "Status": "Active",
				"GeoLoc": map[string]any{"Location": map[string]any{"Town": "LONDON", "PostCode": "SE1 7EH"}}}})
		case "/ORD/2-0-0/organisations":
			q := r.URL.Query()
			if q.Get("RelTypeId") != "RE6" || q.Get("TargetOrgId") != "RJ1" || q.Get("Status") != "Active" {
				http.Error(w, "query", 400)
				return
			}
			writeJSON(w, map[string]any{"Organisations": []any{map[string]any{"Name": "ST THOMAS' HOSPITAL", "OrgId": "RJ122", "Status": "Active", "PostCode": "SE1 7EH", "PrimaryRoleDescription": "NHS TRUST SITE"}}})
		default:
			http.NotFound(w, r)
		}
	})
	items := byKey(run(t, "nhs-ods", adapter.Config{Values: map[string]any{"odsCode": "rj1", "apiUrl": srv.URL + "/ORD/2-0-0"}}))
	trust := items["organisation/ods:RJ1"]
	if trust.Data["name"] != "Guy's and St Thomas' NHS Foundation Trust" || trust.Data["kind"] != "Legal entity" || trust.Data["location"] != "London SE1 7EH" {
		t.Fatalf("trust: %v", trust.Data)
	}
	site := items["organisation/ods:RJ122"]
	if site.Data["name"] != "St Thomas' Hospital" || site.Data["kind"] != "Site" || site.Relations[0].ToKey != "ods:RJ1" {
		t.Fatalf("site: %v", site)
	}
	a, _ := adapter.Get("nhs-ods")
	if a.Check(context.Background(), adapter.Config{Values: map[string]any{"odsCode": "X99", "apiUrl": srv.URL + "/ORD/2-0-0"}})[0].OK {
		t.Fatal("an unknown code should fail the check")
	}
}

// Tokens only go to the address configured, over https unless a test system
// allows http: not to a next-page link on another host.
func TestTokensStayWithTheirHost(t *testing.T) {
	var other []string
	elsewhere := fake(t, func(w http.ResponseWriter, r *http.Request) {
		other = append(other, r.Header.Get("Authorization"))
		writeJSON(w, []any{})
	})
	srv := fake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<`+elsewhere.URL+`/orgs/trust/repos?page=2>; rel="next"`)
		writeJSON(w, []any{map[string]any{"id": 1, "name": "a", "html_url": "https://github.com/trust/a"}})
	})
	cfg := adapter.Config{Values: map[string]any{"org": "trust", "apiUrl": srv.URL, "property": ""}, Secrets: map[string]string{"token": "gh-token"}}
	if items := run(t, "github", cfg); len(items) != 1 || len(other) != 0 {
		t.Fatalf("items %v, requests elsewhere %v", items, other)
	}
	for _, name := range []string{"github", "gitlab", "azure-devops", "okta", "vcenter"} {
		a, _ := adapter.Get(name)
		c := a.Check(context.Background(), adapter.Config{Values: map[string]any{"org": "x", "organisation": "x", "group": "x", "username": "u",
			"apiUrl": "http://example.org", "url": "http://example.org", "domain": "http://example.org"}, Secrets: map[string]string{"token": "t", "password": "p"}})
		if c[0].OK || !strings.Contains(c[0].Detail, "https") {
			t.Errorf("%s should refuse http://: %v", name, c)
		}
	}
}

// TestWindowsExportsFromPester reads the files the real PowerShell scripts
// wrote under Pester with mocked cmdlets (test/powershell), so a change to a
// script that the Go side would no longer understand fails here. It runs
// when PESTER_EXPORTS names the folder (make test-pester; CI).
func TestWindowsExportsFromPester(t *testing.T) {
	dir := os.Getenv("PESTER_EXPORTS")
	if dir == "" {
		t.Skip("PESTER_EXPORTS is not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) < 3 {
		t.Fatalf("expected the SCCM, SCVMM and Hyper-V exports in %s, found %v", dir, files)
	}
	for _, f := range files {
		kind := "hyperv"
		if strings.Contains(filepath.Base(f), "sccm") {
			kind = "sccm"
		}
		a, _ := adapter.Get(kind)
		cfg := adapter.Config{Values: map[string]any{"path": f}}
		for _, c := range a.Check(context.Background(), cfg) {
			if !c.OK {
				t.Fatalf("%s: check %s: %s", f, c.Name, c.Detail)
			}
		}
		items := byKey(run(t, kind, cfg))
		switch filepath.Base(f) {
		case "sccm.json":
			s := items["server/sccm:p01:fs-prd-file01"]
			if s.Data["lastPatched"] != "2026-11-28" || s.Data["serialNumber"] != "VMW-42" || s.Data["ipAddress"] != "10.2.0.5" {
				t.Fatalf("sccm server: %+v", s)
			}
			if a := items["application/sccm:p01:software:electronic patient record client"]; a.Data["sccmDevices"] != 6.0 {
				t.Fatalf("sccm software: %v", items)
			}
			if _, rare := items["application/sccm:p01:software:rare tool"]; rare {
				t.Fatal("software on fewer devices than -MinDevices should be left out")
			}
		case "hyperv-hosts.json":
			vm := items["server/hyperv:vm:7c1e0000-0000-0000-0000-000000000000"]
			if vm.Data["ipAddress"] != "10.3.0.7" || vm.Relations[0].ToKey != "hyperv:host:hv01" || items["cluster/hyperv:cluster:hvclus01"].Data["hosts"] != 2.0 {
				t.Fatalf("hyper-v: %v", items)
			}
		case "hyperv-vmm.json":
			if vm := items["server/hyperv:vm:9a000000-0000-0000-0000-000000000000"]; vm.Data["ipAddress"] != "10.4.0.9" {
				t.Fatalf("scvmm: %v", items)
			}
		}
	}
}
